"""Active tests. Gated on ownership verification or localhost runtime.

Nothing here runs without proof the target is the caller's to test -- either a
passed ownership challenge (Capability.OWNERSHIP_VERIFIED) or a localhost
runtime the user started. See :mod:`vibecheck.redteam.runner` for the gate.
"""

from .runner import RedTeamResult, authorised, run_redteam

__all__ = ["RedTeamResult", "authorised", "run_redteam"]
