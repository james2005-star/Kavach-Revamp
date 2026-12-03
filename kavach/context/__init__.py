"""The context minister (phase 1, advise only): attack patterns matched on the live session map.

    patterns.py   the pattern file (kavach/data/context_patterns.json): loaded, checked, fingerprinted
    matcher.py    one session's matcher: feed records in, findings out (no service code, deterministic)
    minister.py   the service side: one matcher per session tree, fed from the live Mapper's event feed

Nothing here returns a verdict, and nothing here imports a minister or the Speaker.
"""
