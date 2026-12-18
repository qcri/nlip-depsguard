"""depsguard: the guard of the nlip-depsguard plugin for Claude Code, an NLIP service that the plugin runs on this machine.

The modules are copied from the nlip_depsguard package of the nlip-depsguard repository.  The plugin changes how the guard is
started and which advisory data it reads by default; the decision rules are those of that package.  The hook that asks the
guard is scripts/hook.py.  Nothing is imported here, so that each module loads only what it needs.
"""
