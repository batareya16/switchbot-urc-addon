# Changelog

## 0.53.10

- A request from Home Assistant to pause the Bridge before it manages the remote is answered with one plain log line instead of an error with a traceback. The Bridge manages the remote itself and keeps serving presses, so there is nothing to pause.

## 0.53.9

- Fix tiles becoming unreachable until the add-on restarted. When a press's connection closed while Remote Studio was opening its own connection to the remote, the controller refused to start advertising again (status 0x09, connection limit) and the Bridge did not try again, so that tile's address stayed silent. The Bridge now retries after the Studio session and every two seconds until it succeeds.
- A Thermostat press is read even when the connection was put down to the wrong address: the key is found by the key id every encrypted frame carries (each Thermostat remote has its own). Before, such a press was logged as an unhandled write and nothing reached Home Assistant until the add-on restarted.
- The Bridge keeps the last IV it gave for each key, so a press sent on a new connection with the IV of an earlier one, without asking again, is read too.

## 0.53.8

- Reports the number of a **Thermostat** remote from Remote Studio 0.54.1 as a `NUMBER` press of that remote, with `value`, so its actions run in Home Assistant.
- On an address the remote holds a key for, the remote encrypts every key of the tile, not only + and −. The Bridge now decrypts such a key and reports it as the same press as when it arrives unencrypted (for example `OFF`).
- Fix: the `NUMBER` event of 0.53.7 carried the Bridge address as `address`, which Home Assistant reads as the address of the Universal Remote itself; it is now `bridge_address`.

## 0.53.7

- Experimental: the number screen of a `0xF4` tile (+ and −) now reaches Home Assistant. The remote sends that value only to an address it holds a communication key for, and then talks to it like the app talks to an encrypted SwitchBot device: it asks for a session IV and sends the value encrypted. The Bridge now keeps such a key per address (bridge control action `comm_key` with `address`, `key_id` and `key`, kept across restarts), answers the IV request, decrypts the value and sends a `NUMBER` event with `value` (for example `25.0`) and `address`.

## 0.53.6

- When the Bluetooth adapter check fails at start, the log now says why (the adapter could not be opened, the kernel refused the query, or the adapter does not support connectable extended advertising). Before, every failure showed the same message "does not report extended advertising support", which also appeared when the adapter simply could not be opened.
- The start error points to that log line.

## 0.53.5

- The add-on now answers the remote's connection requests the way a phone does. When the remote asks to change the connection parameters (an L2CAP update request, or the link-layer request the controller hands to the host), the add-on accepts it; before, every non-ATT frame from the remote was ignored, which may be what made the remote stop answering when it entered synchronisation mode.
- The log shows what the remote sends besides ATT data during a management session (L2CAP frames and connection, packet length and PHY updates), to find out why an install stalls.

## 0.53.4

- Fixed the connection to the remote dropping in the middle of an IR remote install (`central disconnected: 0x08`). The remote stops answering the radio for several seconds while it stores the transferred code, and the 4 second link timeout ended the connection. The link timeout is now 20 seconds, the same as the official app uses.
- The log now shows how long the remote took to answer each install step.

## 0.53.2

- The remote often refuses the first one or two connection attempts; this is routine, so a refused attempt is now logged at info level and the add-on tries up to six times before it reports a failure.
- Large uploads to the remote no longer pause 50 ms after every chunk, and the log shows how long such an upload took and which ATT MTU the remote granted.

## 0.52.2

- Align the Bridge add-on version with integration release 0.52.2.

## 0.52.1

- Align the Bridge add-on version with integration release 0.52.1.

## 0.52.0

- Align the Bridge add-on version with integration release 0.52.0.

## 0.51.4

- Align the Bridge add-on version with integration release 0.51.4.

## 0.51.3

- Align the Bridge add-on version with the integration release.

## 0.32.5

- Reassemble fragmented scene list replies for Remote Studio.

## 0.32.4

- Receive open button commands and remove the Bridge device key option.

## 0.32.3

- Simplifies the setup guide for adding Bridge remotes from Remote Studio.

## 0.32.2

- Shows Linux adapter names such as `hci0` and `hci1` in setup examples.
- Clarifies that Refresh uses the remote address saved in the integration.

## 0.32.1

- Adds help for each field in the Configuration tab and a complete YAML example in Documentation.

## 0.32.0

- The Bridge automatically assigns and remembers addresses for each dongle.
- All controllers use the same direct Bluetooth transport. **Upgrading requires a dongle with connectable LE Extended Advertising.**

## 0.31.3

- Accepts queued button presses after reconnecting and avoids delivering duplicate events to Home Assistant.

## 0.31.2

- Retries transient management connection failures before writing a command.

## 0.31.0

- Runs management and button handling through the same controller for multi-address bridges.
- Improves handling of concurrent connections and makes management failures easier to identify.
