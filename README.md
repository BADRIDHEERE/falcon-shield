# Unified Cyber Defense

One place to monitor and defend an organization's computers, networks and accounts.
Wazuh, Zeek and Suricata watch the systems. UCD ties what they see to registered
devices, scores it, runs investigations, and controls who may act.

**Status: early development. It does not protect anything yet.** What works today:

- Sign-in with a password and a one-time code, through Keycloak
- Organizations that cannot see each other, six roles, invitations
- A dashboard that shows only real data, and says "not connected" where there is none
- A tamper-evident audit log written by the database
- Device registration: Windows, macOS and Linux computers join through Wazuh with a
  one-time code, after a named administrator has authorized them

Event collection, monitoring and threat detection come next.

## Start it

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/) with at least 4 GB of memory.

    ./start.sh

Open <https://localhost:8443>. Your browser warns about the certificate, because this
computer issued it to itself; continue to the site. The same happens once for the
sign-in page.

The first time, make yourself Super Administrator:

    docker compose exec api python -m ucd.admin first-admin you@example.com

Open the link it prints, choose **Register**, and scan the code with an authenticator
app such as Google Authenticator. You then sign in once more with password and code.

### Add devices

Open **Devices**, register a computer, authorize it, and choose **Connect**. Run the
command it shows on that computer. Only add computers that your organization owns or has
written permission to monitor.

At first only the computer that runs UCD can join. To let others join, start UCD with the
address they can reach it at. This opens port 1517 on this computer:

    ./start.sh 192.168.1.20

If that address changes later, devices that already joined lose contact until they join
again, so use a fixed address or a name.

| To do this | Run |
| --- | --- |
| Stop, keep the data | `docker compose down` |
| Stop and **delete all data** | `docker compose down --volumes` |
| See what is happening | `docker compose logs --follow` |

Somebody lost their phone? Sign in at <https://localhost:8445> as `admin` with the
password in `secrets/keycloak_admin_password`, choose the realm `ucd`, open the person
under Users, then Credentials, and delete the one-time code. They set up a new one at
their next sign-in.

## Before using it for real

This setup is for one computer, and is reachable only from that computer. A real
deployment also needs a proper domain and certificate, email so that addresses are
verified, encrypted disks, backups, and TLS between the services.

Never commit the `secrets` folder. Git already ignores it.

## Code

| Folder | What is in it |
| --- | --- |
| `database` | PostgreSQL schema and rules, with tests |
| `backend` | FastAPI service and the collection service, with tests |
| `web` | React app |
| `deploy` | Dockerfiles, Caddy, Keycloak and Wazuh settings |
| `e2e` | Browser test of the whole path, from sign-in to a device that joins |

### Tests

The tests delete and create databases and roles, so point them at throwaway servers:

    docker run -d --name test-pg -p 5433:5432 -e POSTGRES_HOST_AUTH_METHOD=trust postgres:18
    docker run -d --name test-valkey -p 6380:6379 valkey/valkey:9-alpine

    pip install -e 'backend[dev]'
    export UCD_TEST_DSN="host=localhost port=5433 user=postgres" UCD_TEST_VALKEY=localhost:6380
    pytest database/tests
    (cd backend && pytest)

A new endpoint fails the tests until it is listed with the roles that may use it, in
`backend/tests/test_access.py`.
