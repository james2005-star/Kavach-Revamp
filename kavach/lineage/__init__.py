"""The Mapper: turns the actions of one agent session into a graph of agents, files, hosts, commands and
MCP servers (who started whom, who wrote what, who read it later, what was contacted).

Information only. No minister reads the map and no verdict uses it.

  shellread.py   shell text -> simple commands, from the shell reader's syntax tree
  shellparse.py  shell command -> files read / written / searched / executed / deleted, hosts contacted
  adapters.py    recorded session logs (several formats) -> one common shape; tool name tables
  agentmap.py    the graph builder and its output formats

The offline tools in `evaluation/lineage/` (quality checks, exit checks, samples) use this package.
"""
