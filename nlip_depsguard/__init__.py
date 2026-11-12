"""nlip-depsguard: the guard (an NLIP service), its data readers and the two adapters that ask it before an install runs.

Nothing is imported here, so that `python3 -I nlip_depsguard/claude_code_hook.py` stays one stand-alone file and
`python -m nlip_depsguard.snapshot ...` loads only what it needs.
"""
