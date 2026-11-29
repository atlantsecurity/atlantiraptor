// Icon for a console message (see lib/messages): shield for security
// advisories, coloured by severity (a green check shield once this
// build is patched against it).
import { Info, Megaphone, ShieldAlert, ShieldCheck, TriangleAlert, User } from 'lucide-react';
import { PATCH_LABEL, PATCH_TONE, type AdvisoryStatus, type UserMessage } from '../lib/messages';
import { Badge, cn } from './primitives';

export function SeverityIcon({ m, className }: {
  m: Pick<UserMessage, 'severity' | 'category'> & Partial<Pick<UserMessage, 'advisory'>>; className?: string;
}) {
  const cls = cn('tw:size-4 tw:shrink-0', className);
  if (m.category === 'security' && m.advisory?.state === 'patched') {
    return <ShieldCheck className={cn(cls, 'tw:text-ok')} />;
  }
  if (m.category === 'security') {
    return <ShieldAlert className={cn(cls, m.severity === 'critical' ? 'tw:text-bad' : 'tw:text-warn')} />;
  }
  if (m.severity === 'critical') return <TriangleAlert className={cn(cls, 'tw:text-bad')} />;
  if (m.severity === 'warning') return <TriangleAlert className={cn(cls, 'tw:text-warn')} />;
  if (m.category === 'message') return <User className={cn(cls, 'tw:text-accent')} />;
  if (m.category === 'announcement') return <Megaphone className={cn(cls, 'tw:text-info')} />;
  return <Info className={cn(cls, 'tw:text-info')} />;
}


// Patched in this build / Still vulnerable, with the reason on hover.
export function PatchBadge({ a, short }: { a: AdvisoryStatus; short?: boolean }) {
  const label = short ? { patched: 'Patched', vulnerable: 'Vulnerable', unknown: 'Status unknown' }[a.state] : PATCH_LABEL[a.state];
  return <Badge tone={PATCH_TONE[a.state]} title={a.reason}>{label}</Badge>;
}
