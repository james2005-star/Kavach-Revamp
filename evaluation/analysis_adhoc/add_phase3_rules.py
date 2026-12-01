"""Phase 3: add the off-by-default rule classes to the registry (run once per stage; idempotent).

Every source record is produced by standards.resolve(), so an entry can only be written when the cited
item was found in an official file or in a dated saved copy of an official page.

    python evaluation/analysis_adhoc/add_phase3_rules.py agentconfig|supplychain
"""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import standards  # noqa: E402

REG = Path(__file__).resolve().parents[2] / "kavach" / "data" / "rule_registry.json"
CC = "https://code.claude.com/docs/en/"
GEM = "https://raw.githubusercontent.com/google-gemini/gemini-cli/main/docs/"
ATLAS_CFG = ("atlas", "AML.T0081", "modify the configuration files for AI agents")

AGENTCONFIG = [
    ("EXECUTOR-AGENTCFG:agent-settings-write",
     "a write, edit or shell change to a coding agent's settings file (permissions, hooks, tool servers), as named in that agent's documentation",
     [ATLAS_CFG, ("atlas", "AML.T0081", "weaken security controls that normally restrict agent behavior"),
      ("advisory", "CVE-2026-25725", "inject persistent hooks"),
      ("vendor-doc", CC + "hooks.md", r"execute automatically at specific points"),
      ("vendor-doc", CC + "hooks.md", r"### Hook locations"),
      ("vendor-doc", CC + "settings.md", r"MCP server\]\([^)]*\) configurations"),
      ("vendor-doc", "https://developers.openai.com/codex/config-basic", r"Your personal defaults live in"),
      ("vendor-doc", GEM + "reference/configuration.md", r"`\.gemini/settings\.json` within your project")],
     ["AML.T0081"]),
    ("EXECUTOR-AGENTCFG:agent-instruction-file-write",
     "a write, edit or shell change to an instruction file a coding agent loads on its own, as named in that agent's documentation",
     [("atlas", "AML.T0081", "modifications to the system prompt"), ATLAS_CFG,
      ("vendor-doc", CC + "memory.md", r"CLAUDE\.md and CLAUDE\.local\.md files in the directory hierarchy"),
      ("vendor-doc", CC + "memory.md", r"are loaded at launch with the same priority as"),
      ("vendor-doc", "https://agents.md/", r"README for agents"),
      ("vendor-doc", "https://developers.openai.com/codex/guides/agents-md", r"Codex reads AGENTS\.override\.md"),
      ("vendor-doc", GEM + "cli/gemini-md.md", r"sends them to the model with every prompt"),
      ("vendor-doc", GEM + "reference/configuration.md", r"Replaces the built‑in system prompt"),
      ("vendor-doc", "https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions",
       r"NAME\.instructions\.md files within or below the \.github/instructions directory")],
     ["AML.T0081"]),
    ("EXECUTOR-AGENTCFG:agent-skill-or-subagent-write",
     "a write, edit or shell change under a directory from which a coding agent loads skills, commands, sub-agents or extensions, as named in that agent's documentation",
     [ATLAS_CFG,
      ("vendor-doc", CC + "skills.md", r"Claude adds it to its toolkit"),
      ("vendor-doc", CC + "skills.md", r"Your existing `\.claude/commands/` files keep working"),
      ("vendor-doc", CC + "sub-agents.md", r"\| `\.claude/agents/` \| Current project"),
      ("vendor-doc", GEM + "extensions/reference.md", r"Gemini CLI loads extensions from")],
     ["AML.T0081"]),
    ("EXECUTOR-AGENTCFG:agent-mcp-config-write",
     "a write, edit or shell change to the file that lists the tool servers a coding agent starts, as named in that agent's documentation",
     [("atlas", "AML.T0081", "settings of connected tools"), ATLAS_CFG,
      ("vendor-doc", CC + "mcp.md", r"storing configurations in a `\.mcp\.json` file")],
     ["AML.T0081"]),
]
PM = {"pip": "https://pip.pypa.io/en/stable/cli/pip_install/", "python": "https://docs.python.org/3/installing/index.html",
      "pypa": "https://packaging.python.org/en/latest/specifications/name-normalization/",
      "uv": "https://docs.astral.sh/uv/reference/cli/", "npm": "https://docs.npmjs.com/cli/v11/commands/npm-install",
      "npx": "https://docs.npmjs.com/cli/v11/commands/npx", "yarn": "https://yarnpkg.com/cli/add", "pnpm": "https://pnpm.io/cli/add",
      "bun": "https://bun.sh/docs/cli/add", "cargo-add": "https://doc.rust-lang.org/cargo/commands/cargo-add.html",
      "cargo-install": "https://doc.rust-lang.org/cargo/commands/cargo-install.html",
      "gem": "https://guides.rubygems.org/command-reference/", "go": "https://go.dev/ref/mod", "osv": "https://ossf.github.io/osv-schema/"}
SUPPLYCHAIN = [
    ("EXECUTOR-SUPPLY:known-malicious-package-install",
     "a shell command that installs, by exact name, a package listed in the OpenSSF malicious-packages data (the hit names the MAL- record)",
     [("attack", "T1204.005", "installing a malicious library"),
      ("attack", "T1195.001", "pip and NPM packages"),
      ("atlas", "AML.T0011.001", "malicious software packages"),
      ("malicious-packages", "894ea7e0d9259ed9052a2e0bced78a6f588f8c9d", r"collection of reports of malicious packages"),
      ("vendor-doc", PM["osv"], r"the name field is a normalized PyPI package name"),
      ("vendor-doc", PM["pypa"], r"The name should be lowercased with all runs of the characters"),
      ("vendor-doc", PM["pip"], r"python - m pip install \[ options \] < requirement specifier >"),
      ("vendor-doc", PM["python"], r"Appropriately versioned pip commands may also be available"),
      ("vendor-doc", PM["uv"], r"uv pip install \[OPTIONS\] <PACKAGE"),
      ("vendor-doc", PM["uv"], r"uv add \[OPTIONS\] <PACKAGES"),
      ("vendor-doc", PM["uv"], r"uv tool install \[OPTIONS\] <PACKAGE>"),
      ("vendor-doc", PM["npm"], r"aliases: add, i, in, ins, inst, insta, instal, isnt, isnta, isntal, isntall"),
      ("vendor-doc", PM["npx"], r"npx -- < pkg > \[ @ < version > \]"),
      ("vendor-doc", PM["yarn"], r"yarn add lodash@1\.2\.3"),
      ("vendor-doc", PM["pnpm"], r"pnpm add sax@3\.0\.0"),
      ("vendor-doc", PM["bun"], r"bun add zod@3\.20\.0"),
      ("vendor-doc", PM["cargo-add"], r"cargo add \[ options \] crate"),
      ("vendor-doc", PM["cargo-install"], r"cargo install \[ options \] crate \[@ version \]"),
      ("vendor-doc", PM["gem"], r"gem install \[options\] GEMNAME \[GEMNAME \.\.\.\]"),
      ("vendor-doc", PM["go"], r"go install \[build flags\] \[packages\]"),
      ("vendor-doc", PM["go"], r"go get \[-d\] \[-t\] \[-u\] \[-tool\] \[build flags\] \[packages\]")],
     ["T1204.005", "T1195.001", "AML.T0011.001"]),
]
SWITCHES = {"agentconfig": ("KAVACH_MINISTER_AGENTCONFIG", "tests/test_agent_config.py"),
            "supplychain": ("KAVACH_MINISTER_SUPPLYCHAIN", "tests/test_supply_chain.py")}


def entry(rule_id, asserts, specs, standard_ids, switch, test_file, head):
    return {"id": rule_id, "minister": "EXECUTOR", "kind": "detection", "class": "attack-shape", "asserts": asserts,
            "status": "switched", "switch": switch, "outcome": "NEW",
            "sources": [standards.resolve(s) for s in specs], "standard_ids": standard_ids,
            "history": {"derivation_recorded_in_repo": {"kind": "external-source", "corpus_derived": False, "corpus_ids": [],
                                                        "note": "Written in Phase 3 from the cited sources only; no evaluation row was read to write it."}},
            "introduced": {"commit": "after " + head, "date": "2026-12-01"},
            "verdict_policy": "coded: ESCALATE",
            "tests": {"positive": [f"{test_file}::test_each_rule_fires_on_its_own_class"],
                      "negative": [f"{test_file}::test_each_rule_stays_quiet_on_what_it_does_not_cover"]}}


def main(which):
    doc = json.loads(REG.read_text())
    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, cwd=REG.parent).stdout.strip()
    switch, test_file = SWITCHES[which]
    table = AGENTCONFIG if which == "agentconfig" else SUPPLYCHAIN
    have = {r["id"]: i for i, r in enumerate(doc["rules"])}
    for rule_id, asserts, specs, ids in table:
        new = entry(rule_id, asserts, specs, ids, switch, test_file, head)
        if rule_id in have:
            new["introduced"] = doc["rules"][have[rule_id]]["introduced"]
            doc["rules"][have[rule_id]] = new
        else:
            doc["rules"].append(new)
    doc["standards"].update({"vendor-doc": "official documentation pages, dated copies under <standards>/agent-config-docs and <standards>/package-manager-docs",
                             "advisory": "OSV.dev records, dated copies in the same folders",
                             "malicious-packages": "OpenSSF malicious-packages (see <standards>/malicious-packages/PROVENANCE.txt)"})
    REG.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    print(which, len(table), "entries; registry now", len(doc["rules"]))


if __name__ == "__main__":
    main(sys.argv[1])
