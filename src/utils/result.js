/**
 * Standard BountyBox tool result builder.
 * Every tool returns this exact shape so results can be chained, stored, and rendered uniformly.
 */
function buildResult({
  tool,
  target,
  startedAt,
  finishedAt = new Date().toISOString(),
  status = 'ok',
  summary = '',
  findings = [],
  source = 'bountybox',
  meta = {}
}) {
  return {
    tool,
    target,
    startedAt,
    finishedAt,
    status,
    summary,
    findings,
    source,
    meta
  };
}

module.exports = { buildResult };
