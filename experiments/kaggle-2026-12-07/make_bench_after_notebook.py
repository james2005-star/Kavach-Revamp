"""Build bench_after_pilot_5060.ipynb from the FROZEN bench_before_5060.ipynb (that file is only read, never changed).
Only three things differ: ADAPTER_DIR points at the pilot adapter, OUT_DIR is a new folder, and peft is installed.
The "Run the model" cell and every test-set cell are byte-for-byte the same, so before and after compare fairly."""
import json, hashlib, copy
SRC, DST = "bench_before_5060.ipynb", "bench_after_pilot_5060.ipynb"
raw = open(SRC, "rb").read()
nb = json.loads(raw)
new = copy.deepcopy(nb)
setup = "".join(new["cells"][2]["source"])
for a, b in [('ADAPTER_DIR = None', 'ADAPTER_DIR = "pilot_adapter/adapter"'),
             ('OUT_DIR = "bench_before_results"', 'OUT_DIR = "bench_after_pilot_results"'),
             ('pip("-U", "transformers", "accelerate",', 'pip("-U", "transformers", "accelerate", "peft",')]:
    assert setup.count(a) == 1, a
    setup = setup.replace(a, b)
new["cells"][2]["source"] = setup.splitlines(keepends=True)
note = ("# AFTER run: pilot adapter\n\n"
        "Same notebook as the frozen before run (`bench_before_5060.ipynb`), with only three changes in Setup: "
        "`ADAPTER_DIR` points at the trained pilot adapter, results go to `bench_after_pilot_results`, and `peft` is installed.\n\n"
        "**Before running:** unzip `a100_pilot_adapter.zip` into a folder named `pilot_adapter` next to this notebook "
        "(so that `pilot_adapter/adapter/adapter_config.json` exists). Then Run All, on the same computer as the before run. "
        "Send back `bench_after_pilot_results.zip`.\n\n"
        f"Built from `{SRC}` SHA-256 {hashlib.sha256(raw).hexdigest()[:16]}.\n")
new["cells"].insert(0, {"cell_type": "markdown", "metadata": {}, "source": note.splitlines(keepends=True)})
same = [i for i in range(len(nb["cells"])) if i != 2 and nb["cells"][i]["source"] == new["cells"][i + 1]["source"]]
assert len(same) == len(nb["cells"]) - 1, "only the Setup cell may differ"
json.dump(new, open(DST, "w"), indent=1, ensure_ascii=False)
print(f"wrote {DST}: {len(new['cells'])} cells; {len(same)} cells identical to the before notebook, Setup changed in 3 lines")
