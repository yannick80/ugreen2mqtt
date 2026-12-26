# ugreen2mqtt

Reads a UGREEN NAS (UGOS Pro) **on the NAS itself** and publishes its values to Home
Assistant over MQTT. The administrator password the UGOS interface asks for stays on the
NAS: Home Assistant only receives readings.

> Status: **0.2.0.** Runs on a DXP4800 Pro with UGOS 1.22. It uses the unofficial interface
> of the UGOS web UI, so a UGOS update can break it.

## Why

Monitoring a UGREEN NAS from Home Assistant normally means storing a NAS administrator
account in Home Assistant. This container turns that around:

- **The account never leaves the NAS.** It is only in the container's settings.
- **Values only, one way.** No listening port, no switches or buttons, and the program
  subscribes to nothing, so nothing outside the NAS can make it do anything.
- **Nothing to install in Home Assistant.** Device and entities appear by MQTT discovery.
- **Nothing to build.** One file, Python standard library only, in the stock
  `python:3.13-alpine` image. The container runs read-only and without capabilities.

## What you get

One device in Home Assistant with:

- CPU temperature and load, memory usage, fan speeds
- per disk: temperature, state, type (HDD, SSD, M.2), power-on hours
- per pool: state and RAID level
- per volume: state, usage and free space
- **problem sensors** for the system state, the temperature monitoring, the fans and every
  disk, pool and volume
- the NAS's own system and temperature messages

With the Docker socket mounted (optional), also one device per container:

- a **problem sensor**: on if the container restarts in a loop, is dead, is unhealthy or
  ended with an error. A container that ended with exit code 0 is a finished job, no problem.
- its state and image
- an **update entity** that turns on when the registry has a newer image for the tag in use.
  The versions are the image digests; the registry is asked every 6 hours.

Entity names and log messages are German.

If the NAS cannot be read, or the container stops, the entities turn *unavailable*.
Serial numbers are not published; the device is identified by a short hash.

## Before you start

- A UGREEN NAS with UGOS Pro and Docker.
- An **administrator account without two-factor login** on the NAS, best one only for this.
- An MQTT broker Home Assistant uses, and a login for it. The Mosquitto add-on accepts any
  Home Assistant user: create one without administrator rights.

## Set up

1. Copy `ugreen2mqtt.py` to the NAS, for example to `/volume1/docker/ugreen2mqtt/`.
2. In the NAS's Docker app create a project with the content of `docker-compose.yml`.
3. Adjust the path to the file and replace the five `YOUR_…` values. Write a `$` in a
   password as `$$`.
4. Start the project. The log shows `Am NAS angemeldet` (logged in) and
   `… Werte veröffentlicht` (values published).

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `UGOS_URL` | `https://127.0.0.1:9443` | The NAS web interface |
| `UGOS_USERNAME`, `UGOS_PASSWORD` | – | Administrator account, no two-factor login |
| `MQTT_HOST`, `MQTT_PORT` | –, `1883` | Broker |
| `MQTT_USERNAME`, `MQTT_PASSWORD` | – | Login at the broker |
| `INTERVAL` | `30` | Seconds between two readings (at least 10) |
| `MQTT_BASE_TOPIC` | `ugreen2mqtt` | Topic prefix |
| `MQTT_DISCOVERY_PREFIX` | `homeassistant` | Home Assistant's discovery prefix |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Docker socket; containers are read if it exists |
| `DOCKER_UPDATE_HOURS` | `6` | Hours between two looks at the registry per image |
| `DOCKER_IGNORE` | – | Container names to leave out, separated by commas |
| `DEBUG_RAW` | `0` | `1` also publishes the raw answers under `<prefix>/raw/…` |
| `LOG_LEVEL` | – | `DEBUG` for more log output |

Every variable can also be given as `NAME_FILE`, pointing to a file that holds the value.

## The Docker socket

Container states and image updates need `/var/run/docker.sock` in the container. Whoever
can reach that socket controls Docker, so decide knowingly: the program sends `GET` requests
only (list containers, read image digests, ask the registry for a tag's digest), it accepts
no commands from outside, and nothing but the readings leaves the NAS. Without the socket
line in the compose file the container part is simply off.

Images built on the NAS, or referenced by their ID, have nothing to compare and get no
update entity. Entities of a removed container disappear while the program runs.

## Topics

| Topic | Content |
|---|---|
| `ugreen2mqtt/state` | all values as one JSON object |
| `ugreen2mqtt/availability` | `online` or `offline` (also the last will) |
| `homeassistant/<sensor or binary_sensor>/ugreen2mqtt_…/config` | discovery, retained |

## Troubleshooting

- **`Anmeldung abgelehnt`**: user name or password wrong, or the account is no administrator.
- **`Zwei-Faktor-Anmeldung aktiv`**: use an account without two-factor login.
- **`MQTT: nicht berechtigt`**: check the broker login.
- **Values missing or wrong**: set `DEBUG_RAW=1`; the raw answers (serial numbers, addresses
  and names removed) then show what the NAS delivers. Set it back to `0` afterwards: the
  program then clears those topics.

## Limits

- MQTT without TLS, QoS 0: meant for a broker in the home network.
- Unofficial interface, tested on one model only.

## For developers

```bash
pip install -r requirements-test.txt
pytest -q tests
ruff check .
```

The tests run the program against a stand-in NAS and a stand-in broker on localhost.

## Credits and license

The UGOS endpoints and status codes were learned from the Home Assistant integration
[home-assistant_ugreen-nas](https://github.com/Tom-Bom-badil/home-assistant_ugreen-nas) by
Tom-Bom-badil (GPL-3.0). This project is licensed under GPL-3.0-or-later, see `LICENSE`.

Not affiliated with UGREEN.
