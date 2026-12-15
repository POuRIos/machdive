# ReflexBus Action Batch Specification

Pass an array of up to 64 `ActionStep` objects to `machdive_act` / `POST /act`:

## Window Operations
- `{"op": "focus", "app": "Notepad"}`
- `{"op": "launch", "command": "notepad.exe", "args": []}`
- `{"op": "minimize", "app": "Notepad"}`
- `{"op": "maximize", "app": "Notepad"}`
- `{"op": "restore", "app": "Notepad"}`
- `{"op": "close_window", "app": "Notepad"}`

## Pointer Operations
- `{"op": "move", "x": 500, "y": 300, "smooth_ms": 0}`
- `{"op": "hover", "x": 500, "y": 300, "duration_ms": 120}`
- `{"op": "click", "x": 500, "y": 300}`
- `{"op": "rclick", "x": 500, "y": 300}`
- `{"op": "dblclick", "x": 500, "y": 300}`
- `{"op": "triple_click", "x": 500, "y": 300}`
- `{"op": "mouse_down", "x": 500, "y": 300, "button": "left"}`
- `{"op": "mouse_up", "x": 500, "y": 300, "button": "left"}`
- `{"op": "drag", "from_x": 100, "from_y": 200, "to_x": 500, "to_y": 200, "duration_ms": 180}`
- `{"op": "scroll", "x": 500, "y": 300, "delta": -3}`

## Keyboard & Clipboard Operations
- `{"op": "paste", "text": "Multiline or Unicode text", "enter": true, "restore_clipboard": true}`
- `{"op": "type", "text": "Hello", "enter": false}`
- `{"op": "press", "combo": "ctrl+shift+p"}`
- `{"op": "key_down", "key": "shift"}`
- `{"op": "key_up", "key": "shift"}`

## Live-Video Synchronization & HUD Operations
- `{"op": "wait_motion", "timeout_ms": 3000}`
- `{"op": "wait_settle", "quiet_ms": 90, "timeout_ms": 3000}`
- `{"op": "wait_region_change", "region": {"x": 0, "y": 0, "w": 400, "h": 300}, "timeout_ms": 3000}`
- `{"op": "sleep", "ms": 200}`
- `{"op": "hud_annotate", "rect": {"x": 400, "y": 250, "w": 200, "h": 60}, "label": "Target Button", "ttl_ms": 2500}`
- `{"op": "hud_clear"}`
