# Windows (not tested)

The demo was tested on macOS only. On Windows these steps should work, but nobody has tried them.
If anything fails, present from a Mac, or use the screenshots in `kavach-code/docs/demo/ministers/screens/`.

In PowerShell, inside this folder (Python 3.12 from python.org installed, with "py" launcher):

```powershell
py -3.12 -m venv venv
venv\Scripts\python -m pip install -r kavach-code\requirements-demo.txt
cd kavach-code
$env:KAVACH_LIVE_MAP="on"; $env:KAVACH_CONTEXT_MINISTER="on"; $env:KAVACH_DEMO_VIEW="on"
..\venv\Scripts\python -m uvicorn kavach.api:app --host 127.0.0.1 --port 8188 --log-level warning
```

Open http://127.0.0.1:8188/demo/map in the browser. In a second PowerShell window, inside this folder:

```powershell
venv\Scripts\python kavach-code\scripts\demo\replay.py kavach-code\scripts\demo\kits\<kit>.jsonl --step
```
