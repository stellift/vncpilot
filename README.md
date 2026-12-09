# vncpilot

Scriptable VNC client with RSA-AES encryption (RA2 and RA2_256), for driving a remote desktop from the command line.

## Install

```sh
go install github.com/stellift/vncpilot@latest
```

## Usage

```sh
export VNC_USERNAME=user VNC_PASSWORD=secret
vncpilot -s host:5900 capture screen.png
vncpilot -s host key super-t pause 1 type 'echo hi' key enter
vncpilot -s host move 500 400 click
```

Commands: `capture FILE`, `type TEXT`, `key COMBO`, `move X Y`, `click [BUTTON]`, `pause SECONDS`.

To use a viewer that lacks RSA-AES, run a local proxy and point the viewer at it:

```sh
vncpilot -s host proxy 127.0.0.1:5999
```

The server key is trusted on first use and pinned in `~/.config/vncpilot/known_hosts`. Unencrypted servers are refused unless `-insecure` is passed.
