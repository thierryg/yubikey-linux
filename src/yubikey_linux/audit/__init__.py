"""Security posture audit (the engineer's dashboard).

Read-only checks grouped by domain. Each :class:`Check` returns a
:class:`Finding` with a status, a severity, evidence and -- whenever the
configurator can fix it -- the id of the usage that remediates it. The
:class:`Auditor` aggregates findings into a weighted score per domain and
overall, rendered by the CLI (``yubikey-linux audit``), the API
(``GET /v1/audit``) and the GUI dashboard tab.
"""
