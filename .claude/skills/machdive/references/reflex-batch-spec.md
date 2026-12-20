# ReflexBus & Visual Reflex Specification

## ReflexBus `ActionStep` Operations (up to 64 per batch)
- **Window:** `focus`, `launch`, `minimize`, `maximize`, `restore`, `close_window`
- **Pointer:** `move`, `hover`, `click`, `rclick`, `dblclick`, `triple_click`, `mouse_down`, `mouse_up`, `drag`, `scroll`
- **Keyboard & Clipboard:** `paste` (UTF-16 + clipboard restore), `type`, `press`, `key_down`, `key_up`
- **Live Sync & HUD:** `wait_motion`, `wait_settle`, `wait_region_change`, `sleep`, `hud_annotate`, `hud_clear`

Note: In v2.0, `settle_after` defaults to `false` for instant dispatch. Add an explicit `{"op": "wait_settle", "quiet_ms": 90}` step only when waiting for an animation to finish.

## `machdive_reflex` Trigger Kinds
- `motion`: fires on the first GPU frame with `changed_ratio >= min_changed_ratio`
- `settle`: fires when `quiet_ms` reaches threshold
- `region_change`: fires when any tile inside `region` (`{x,y,w,h}`) mutates
- `popup`: fires when `motion_state == popup_detected`
- `window_appear`: fires when a visible window matches `app` substring
