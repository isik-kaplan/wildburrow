# Client

## Install and log in

`wildburrow` alone, in a terminal, asks what to do: open a tunnel, log in, mint a token, see or end sessions, or set
up or change a server running here. Each choice asks for what it needs.

```sh
uv tool install wildburrow    # or: pipx install wildburrow
wildburrow login tunnel.example.com
wildburrow 3000 myapp         # https://myapp.tunnel.example.com
```

`login` asks the server how to log in to it and starts from that: the server publishes its transports, the auth
methods each takes, its SSH port, and the transport and method it suggests. So for most servers the server's name is
all a client needs.

- Options you pass win: `--transport`, `--auth`, `--ssh-port`, `--identity`, `--token`, `--user`, `--url`. One the
  server doesn't offer is refused, naming what it does offer.
- `--token` means `--auth token`, over websocket where the server suggests ssh, since tokens only travel over
  websocket. `--auth` given as well wins.
- Given no server in a terminal, `login` asks for each setting, offering only what the server runs and starting from
  its suggestions. A choice it doesn't need to ask, because the server offers only one, is skipped and said.
- A server older than 0.2.0 publishes nothing, so `login` falls back to `ssh` and `key` and says so.
- The answers live in `~/.config/wildburrow/config.toml`, readable only by you, until you log in again or
  `wildburrow logout`. Nothing in it expires; every tunnel logs in afresh.
- A command that needs a server, run in a terminal with none saved and no `--server`, logs in first.

```sh
wildburrow login tunnel.example.com --transport websocket --identity ~/.ssh/id_ed25519
wildburrow login tunnel.example.com --token wb1...      # a token someone minted for you
wildburrow logout                                       # forget the default login
```

## Several servers

Each server gets a login of its own, saved by name. `login` names it after the first part of the server's host
(`tunnel` for `tunnel.example.com`), or keeps the name the server's login already has; `--login NAME` names it yourself.
The first login saved is the default, the one every command uses unless told another.

```sh
wildburrow login work.example.com --token wb1...        # saved as work, beside the default
wildburrow 3000 app --login work                         # this run uses work
WILDBURROW_CLIENT_LOGIN=work wildburrow tunnels          # or every run in this shell
wildburrow logins                                        # each login, its server and how it logs in
wildburrow logins --check                                # and which wildburrow each server runs
wildburrow logins default work                           # make work the default
wildburrow logins rename work job
wildburrow logout work                                   # forget one; --all forgets every one
wildburrow info --login work                             # what work's server runs, and which side is behind
```

- A name already taken by another server's login is asked for again, or refused without a terminal.
- Forgetting the default makes the only login left the default, or asks which one when there are several.
- `--server HOST` uses the login saved for HOST. A server with none gets nothing of another server's login, only
  the settings every login shares and the options given.
- `--config-file PATH` reads, and saves into, another file for that one run: your usual file isn't touched.
  `login` and `join` make the file when it isn't there; every other command fails rather than read nothing.
  It has no variable, so a shell can't quietly move your config elsewhere.

## Opening a tunnel

```sh
wildburrow 3000 myapp '*.myapp'               # both names, to local port 3000
wildburrow 3000 myapp --server other.example.com
WILDBURROW_CLIENT_TOKEN=wb1... wildburrow 3000 app    # logs in with this token over websocket, whatever is saved
```

`wildburrow PORT NAME...` is short for `wildburrow connect PORT NAME...`. Every `login` option works here too, for
this run only. `--local-host` is where the local port listens (default `localhost`). 

Every client option can be set by a variable instead: `WILDBURROW_CLIENT_` and its name, as in
`WILDBURROW_CLIENT_LOCAL_HOST`, `WILDBURROW_CLIENT_SERVER` or `WILDBURROW_CLIENT_TOKEN`. An option wins over its
variable. The server's own variables are the `WILDBURROW_*` ones without `CLIENT_`, so one shell can hold both. A
choice made for one run, like whose sessions `kick` ends or a token's names, has no variable. `wildburrow connect`
alone, in a terminal, asks for the port and names, then whether to lock it.

Requests reach your app unchanged, so websockets, server-sent events and streaming responses work as they do locally.
Every response carries `X-Robots-Tag: noindex, nofollow`, keeping search engines away, unless the server lets the
tunnel be indexed: by default only when you pass `--index` (`WILDBURROW_CLIENT_INDEX`), and never when the server's
`WILDBURROW_INDEX` is `never`. `--no-index` keeps it out on a server that indexes by default. An ssh tunnel takes the
server's default.
With HTTPS, visitors use `wss://` and your app sees plain `ws://`.

An app that speaks HTTP/2 without TLS (h2c), as Go and gRPC servers can, gets HTTP/2 from the server: every visitor's
requests share one connection to it, and trailers pass through, so gRPC works. The client finds out once, when your app
first listens, and says what it found. It asks with a request your app's log shows as the server's, offering to switch
to HTTP/2: `OPTIONS /wildburrow-http2-check`, from the user agent
`wildburrow (checking whether this app speaks HTTP/2)`, with the server's `WILDBURROW_NAME` in place of `wildburrow`.
`--http-check-path` (`WILDBURROW_CLIENT_HTTP_CHECK_PATH`) asks for another path. An HTTP/1.1 app answers it like any
request and sees nothing else. Only an app that doesn't answer it in HTTP/1.1, as one speaking nothing but HTTP/2
doesn't, then gets HTTP/2's opening bytes, which can't carry a name. An app that speaks both but turns down the switch,
like hyper's, is taken for HTTP/1.1: give it `--http 2`. `--http 1` (`WILDBURROW_CLIENT_HTTP`) skips the check and
keeps HTTP/1.1; `--http 2` skips it and always speaks HTTP/2. If an app taken for HTTP/2 doesn't answer in it, the
server goes back to HTTP/1.1 for that tunnel. Needs `--transport websocket` and a 0.10.0 server; an ssh tunnel's app
gets HTTP/1.1.

Over websocket, every visitor's requests travel inside the one connection the client keeps with the server, as they do
over ssh, so a new request goes at once instead of after a new TLS connection. A server before 0.11.0 gets a websocket
for each request instead, as older clients give every server.

A client and server of different releases still work together: each uses only what both know. When one side is
missing features the other has, the client prints a `note:` naming the release to upgrade to. It names the client
when the client is older (from a 0.11.0 server, which tells any older client) and the server when the server is
older (from a 0.11.0 client).

`--lock alice:pw`, `--lock-guest`, `--link` or `--links 3` locks the tunnel: visitors log in on a page the server serves, with a password or a
one-time link, before anything reaches your app. See [locks.md](locks.md).

## Saving settings

Any client setting a variable can give can also be saved in `~/.config/wildburrow/config.toml`, below its option and
variable: an option wins over its variable, a variable over an answer you type, an answer over what's saved, and what's
saved over the built-in default. A question starts from what's saved.

A setting is saved for every login, or for one: what a login saves wins over what's saved for all of them. How to
reach a server (`server`, `transport`, `auth`, `user`, `identity`, `token`, `url`, `ssh_port`) is only ever a
login's own.

```sh
wildburrow config                              # every setting, its value, and where it comes from
wildburrow config set local-host 127.0.0.2     # for every login
wildburrow config set retry-max 5 --login work # for work only
wildburrow config set lock-expires 12h         # every locked tunnel's logins last 12 hours
wildburrow config unset local-host
```

`login` saves the connection settings in its login, and `logout` forgets only that login.

The file says its format in `format`. A wildburrow from before 0.12.0 wrote one login and no format; the first command
of a newer one turns that into a login named after its server, made the default, and says so once. An older
wildburrow can't read the newer file, so going back to one means logging in again. A file from a newer wildburrow
than yours is refused, untouched, rather than misread.

## Transports

| Transport | How it connects | Auth methods |
|---|---|---|
| `ssh` | your `ssh` binary, port 2222, one `-R` per name | `key`, `password` |
| `websocket` | `wss://tunnel.example.com` on 443 | `key` (signed with `ssh-keygen -Y sign`), `password`, `token` |

`websocket` gets through networks that only let HTTPS out. Tokens, locks, `wildburrow names`, `tunnels`, `kick`,
and `links` only work over it.

## Staying up

When the connection drops, the client reconnects and binds its names again, waiting `--retry-delay` seconds (default 1)
and doubling up to `--retry-max` (default 30). Over websocket it also waits for a server that isn't reachable yet.

- A refused login or a refused name ends the client instead: retrying wouldn't change the answer.
- So does the server ending the session on purpose, because its token expired or someone ran `wildburrow kick`; the
  client prints `closed: ` and the reason. See [sessions.md](sessions.md).
- `--no-reconnect` makes any disconnect end it.
- `login` saves these flags in its login like the others, and `connect` overrides them for a run.
- Reconnecting takes back your own names straight away, even before the server has noticed the old connection is gone.

## Never asking

`--no-input` (as in `wildburrow --no-input 3000 app`), or `WILDBURROW_NO_INPUT=1`, turns off every question: a command
missing something fails instead of asking, a password login fails rather than prompting, and `ssh` runs with
`BatchMode=yes`. Without a terminal nothing is asked anyway; this is for a terminal that shouldn't be asked, as in
`docker run -it`.

## Proxies

The websocket transport goes through an HTTP proxy from `HTTPS_PROXY` (or `HTTP_PROXY`) unless `NO_PROXY` excludes the
server, and so does `login` when it asks the server how to log in. The ssh transport follows your SSH config, so a
`ProxyJump` or `ProxyCommand` there applies.

## Without the client

Plain `ssh` works too:

```sh
ssh -T -p 2222 -R '*.foo:80:localhost:3000' tunnel.example.com
```
