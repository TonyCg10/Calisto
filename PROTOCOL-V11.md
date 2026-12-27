# Calisto local protocol v11

**Status: draft.** Version 11 extends [PROTOCOL-V10.md](PROTOCOL-V10.md) and repeats none of it: transport,
envelope, state messages, errors, actions and the v1 to v10 areas are as there. `calisto-session` speaks 1 to 11;
`calistod` is unchanged (`[6]`). The earlier documents and `proto/fixtures/v1/` to `v10/` do not change a byte.
This file freezes when the author freezes it.

A profile can have an X server of its own: the application's windows go through it instead of Wayland, and it shows
no other application's windows. The session's X11 is never offered.

## 1. Negotiation

- A client sends `"version":11` on every request. `hello.supported_versions` of `calisto-session` is
  `[1,2,3,4,5,6,7,8,9,10,11]`. A service answers each request at the version the request used.
- A peer at 1 to 10 never sees a v11 addition.

| Addition | Shape |
|---|---|
| `profiles` item | `values.x11`: `true` when the profile has its own X server; absent when it does not |
| `overview` item | `profiles.x11_ready`: whether `/usr/bin/xwayland-satellite` and `/usr/bin/Xwayland` are installed |
| Action `profile_set` | `key` may be `x11`. Below v11 it is an `invalid_request` |

## 2. Who gets it

- `profile_create`, `appimage_install` and `appimage_update` give an application that needs X11 (`x11` of
  `profile_candidates` and of `appimage_inspected` is not `null`; their shape does not change) its own server, without a
  question. Up to v10 the documents say such an application is refused; the service no longer does it for any
  peer, and clients of those versions refuse it on their own side.
- `x11_required` now means that the application needs X11 and the two programs are not both installed. `profile_set`
  of `x11` to `true` is refused with it too; to `false` always works.
- An update, a rollback and an accepted key change `x11` only when the two versions differ: the new one needs X11,
  `true`; only the old one did, `false`. Otherwise it stays as the person left it. The change is part of the action's
  effects and of its undo.

## 3. Fixtures

`proto/fixtures/v11/` holds `hello`, `profiles`, `overview`, `act`, `result` and `errors`, one JSON message or
request per line, in the same format as the earlier fixtures. Tests parse every line and serialise it back to the
same value.
