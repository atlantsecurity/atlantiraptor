package artifacts_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/Velocidex/ordereddict"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"www.velocidex.com/golang/velociraptor/file_store/test_utils"
	"www.velocidex.com/golang/velociraptor/services"
	vql_subsystem "www.velocidex.com/golang/velociraptor/vql"
	"www.velocidex.com/golang/velociraptor/vql/acl_managers"
	"www.velocidex.com/golang/vfilter"

	_ "www.velocidex.com/golang/velociraptor/vql_plugins"
)

const (
	iocSweepArtifact = "definitions/Generic/Detection/IOCSweep.yaml"

	// Well-formed indicators that match nothing on the test machine.
	absentSHA256 = "9f2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1a3b5d7f9c1e3a5b7d9f"
	absentSHA1   = "7c9e0b2d4f6a8c0e1a3b5d7f9c1e3a5b7d9f2c4e"
	absentMD5    = "3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1a"
	absentIP     = "203.0.113.9" // TEST-NET-3, never routed
	absentDomain = "atlantiraptor-ioc-sweep-test.invalid"
)

// What the stubbed Windows DNS client cache holds.
var dnsCache = []string{
	"C2.Bad-Domain.test",
	"login.evil-domain.test",
	"notevil-domain.test",
	"harmless.test",
}

// lockedBuffer collects the query log: scope.Log is called from several
// goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (self *lockedBuffer) Write(p []byte) (int, error) {
	self.mu.Lock()
	defer self.mu.Unlock()
	return self.buf.Write(p)
}

func (self *lockedBuffer) String() string {
	self.mu.Lock()
	defer self.mu.Unlock()
	return self.buf.String()
}

type IOCSweepTestSuite struct {
	test_utils.TestSuite
}

func (self *IOCSweepTestSuite) SetupTest() {
	self.TestSuite.SetupTest()
	self.LoadArtifactFiles(iocSweepArtifact)

	// The DNS cache is only read on Windows, through WMI. Give every
	// platform the same Windows host with a known cache.
	vql_subsystem.OverridePlugin(vfilter.GenericListPlugin{
		PluginName: "info",
		Function: func(ctx context.Context, scope vfilter.Scope,
			args *ordereddict.Dict) []vfilter.Row {
			return []vfilter.Row{ordereddict.NewDict().Set("OS", "windows")}
		},
	})
	vql_subsystem.OverridePlugin(vfilter.GenericListPlugin{
		PluginName: "wmi",
		Function: func(ctx context.Context, scope vfilter.Scope,
			args *ordereddict.Dict) []vfilter.Row {
			rows := []vfilter.Row{}
			for _, entry := range dnsCache {
				rows = append(rows, ordereddict.NewDict().
					Set("Entry", entry).Set("Data", "198.51.100.7"))
			}
			return rows
		},
	})
}

// sweep runs the artifact and returns the "type value" of every result
// row and of every alert it raised, each sorted and without duplicates.
func (self *IOCSweepTestSuite) sweep(iocs []string, hash_glob string) (rows, alerts []string) {
	t := self.T()

	manager, err := services.GetRepositoryManager(self.ConfigObj)
	require.NoError(t, err)
	repository, err := manager.GetGlobalRepository(self.ConfigObj)
	require.NoError(t, err)

	logs := &lockedBuffer{}
	scope := manager.BuildScope(services.ScopeBuilder{
		Config:     self.ConfigObj,
		ACLManager: acl_managers.NullACLManager{},
		Repository: repository,
		Logger:     log.New(logs, "", 0),
		Env: ordereddict.NewDict().
			Set("IOCsCSV", "Type,Value,Note\n"+strings.Join(iocs, "\n")+"\n").
			Set("HashGlobArg", hash_glob),
	})

	vql, err := vfilter.Parse(`SELECT IOCType, IOC FROM Artifact.Generic.Detection.IOCSweep(
	   IOCs=IOCsCSV, HashGlob=HashGlobArg)`)
	require.NoError(t, err)

	seen_rows := map[string]bool{}
	for row := range vql.Eval(self.Ctx, scope) {
		dict := vfilter.RowToDict(self.Ctx, scope, row)
		ioc_type, _ := dict.GetString("IOCType")
		ioc, _ := dict.GetString("IOC")
		seen_rows[ioc_type+" "+ioc] = true
	}
	scope.Close()

	// alert() logs each new alert once as ALERT:<json>.
	seen_alerts := map[string]bool{}
	for _, line := range strings.Split(logs.String(), "\n") {
		serialized, is_alert := strings.CutPrefix(strings.TrimSpace(line), "ALERT:")
		if !is_alert {
			continue
		}
		alert := struct {
			EventData struct {
				IOC     string `json:"ioc"`
				IOCType string `json:"ioc_type"`
			} `json:"event_data"`
		}{}
		require.NoError(t, json.Unmarshal([]byte(serialized), &alert), line)
		seen_alerts[alert.EventData.IOCType+" "+alert.EventData.IOC] = true
	}

	return sortedKeys(seen_rows), sortedKeys(seen_alerts)
}

func sortedKeys(set map[string]bool) []string {
	res := make([]string, 0, len(set))
	for k := range set {
		res = append(res, k)
	}
	sort.Strings(res)
	return res
}

// An indicator must only raise an alert when it was found: one alert
// per result row and no others.
func (self *IOCSweepTestSuite) TestAlertsOnlyForMatches() {
	t := self.T()

	// The temporary directory can be given as a Windows short path
	// (C:\Users\RUNNER~1\...), which glob() does not walk: use its
	// real name.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	malware := []byte("pretend this is malware")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "dropper.bin"), malware, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("an ordinary file"), 0600))
	hash_glob := filepath.ToSlash(dir) + "/**"

	sha256_sum := sha256.Sum256(malware)
	sha1_sum := sha1.Sum(malware)
	md5_sum := md5.Sum(malware)
	malware_sha256 := hex.EncodeToString(sha256_sum[:])
	malware_sha1 := hex.EncodeToString(sha1_sum[:])
	malware_md5 := hex.EncodeToString(md5_sum[:])

	dropper_path := filepath.ToSlash(filepath.Join(dir, "dropper.bin"))
	missing_path := filepath.ToSlash(filepath.Join(dir, "not-here.bin"))

	// A connection the sweep can see in netstat().
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	conn, err := net.Dial("tcp4", listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()

	for _, test_case := range []struct {
		name     string
		iocs     []string
		expected []string
	}{{
		name: "hashes that are on no file raise nothing",
		iocs: []string{
			"sha256," + absentSHA256 + ",",
			"sha1," + absentSHA1 + ",",
			"md5," + absentMD5 + ",",
		},
		expected: []string{},
	}, {
		name: "only the matching hashes alert",
		iocs: []string{
			"sha256," + malware_sha256 + ",dropper",
			"sha256," + absentSHA256 + ",",
			"SHA1," + strings.ToUpper(malware_sha1) + ",dropper",
			"sha1," + absentSHA1 + ",",
			"md5," + malware_md5 + ",dropper",
			"md5," + absentMD5 + ",",
		},
		expected: []string{
			"md5 " + malware_md5,
			"sha1 " + strings.ToUpper(malware_sha1),
			"sha256 " + malware_sha256,
		},
	}, {
		name: "file names",
		iocs: []string{
			"filename,DROPPER.BIN,",
			"filename,not-here.bin,",
			"sha256," + absentSHA256 + ",",
		},
		expected: []string{"filename DROPPER.BIN"},
	}, {
		name: "paths",
		iocs: []string{
			"path," + dropper_path + ",",
			"path," + missing_path + ",",
		},
		expected: []string{"path " + dropper_path},
	}, {
		name: "network connections",
		iocs: []string{
			"ip,127.0.0.1,",
			"ip," + absentIP + ",",
		},
		expected: []string{"ip 127.0.0.1"},
	}, {
		name: "dns cache, subdomains included",
		iocs: []string{
			"domain,c2.bad-domain.test,",
			"domain,evil-domain.test,",
			"domain," + absentDomain + ",",
		},
		expected: []string{
			"domain c2.bad-domain.test",
			"domain evil-domain.test",
		},
	}} {
		t.Run(test_case.name, func(t *testing.T) {
			rows, alerts := self.sweep(test_case.iocs, hash_glob)

			assert.Equal(t, rows, alerts,
				"alerts raised must be exactly the indicators found")
			assert.Equal(t, test_case.expected, rows)
			for _, absent := range []string{absentSHA256, absentSHA1, absentMD5, absentIP, absentDomain} {
				assert.NotContains(t, strings.Join(alerts, "\n"), absent,
					fmt.Sprintf("alert for %v, which is not on this host", absent))
			}
		})
	}
}

func TestIOCSweep(t *testing.T) {
	suite.Run(t, &IOCSweepTestSuite{})
}
