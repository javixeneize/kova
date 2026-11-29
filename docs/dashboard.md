# 📊 The collector and the dashboard

The collector is where every agent reports. It keeps it all in one SQLite file and serves the dashboard
and its API. It needs Flask and nothing else: the dashboard ships already built inside it. 📦

## 🚀 Starting the collector

```sh
pip install -e ".[server]"     # once: Kova with Flask
kova-server
```

Without installing, from a checkout with Flask available:

```sh
python -m iast_server
```

It prints where it listens and which database it uses. Open that address in a browser:

```text
Kova 0.1.0 on http://localhost:8800 (database: /path/to/iast.db)
```

| Option | Default | Meaning |
|---|---|---|
| `--host` | `127.0.0.1` | the address to listen on; `0.0.0.0` for a shared server |
| `--port` | `8800` | the port |
| `--db` | `IAST_SERVER_DB`, else `iast.db` | the SQLite file, created if missing |
| `--token` | `IAST_SERVER_TOKEN` | agents must send `Authorization: Bearer <token>` |
| `--allowed-host` | none | another host name the dashboard is opened by (repeatable) |

Agents point at it with `--collector http://<host>:<port>` (and `--token` when it has one). See
[agent.md](agent.md).

## Security

The collector stores attack payloads and request values, so it is careful with them:

- It listens on 127.0.0.1 and accepts only `localhost` Host headers, against DNS rebinding. For a
  shared server, add `--host 0.0.0.0 --allowed-host kova.example.internal`.
- With `--token`, agents must send the token to report. Without one, anyone who reaches the port can
  send findings; the collector warns about it when it listens beyond localhost.
- The API accepts JSON only, so a form on another site cannot post to it.
- The dashboard never renders findings as HTML, and is served with a strict Content-Security-Policy.
- There are no users or login yet: on a shared server, put the dashboard behind your SSO proxy.
- Behind a proxy, keep response buffering off for `/api/stream` (the collector already sends
  `X-Accel-Buffering: no` for nginx).

## 🗄️ The data

Everything lives in the SQLite file given by `--db` (`iast.db` in the folder you start the collector
from, by default).

- **Do not commit it or share it.** It holds what the agents saw: attack payloads, parameter values,
  and file paths from the machines the apps ran on. The repository's `.gitignore` leaves out `*.db`
  and any copy of it.
- Each report is kept as an event for 30 days, for the charts and the attack counts. Findings and
  their triage are kept until you delete them.
- When a new version of the collector changes the database, it migrates it as it starts. Copy the
  file first if you want to keep the old one: `sqlite3 iast.db ".backup iast.db.before-upgrade"`.
- To delete one app's data, open the app and use the bin button at the top right. To start from
  nothing, stop the collector and delete the file.

## 🖥️ The dashboard

The bar at the top has the app switcher (Kova / app), the page tabs, the export button and, inside an
app, the button that deletes its data. The theme switch (light, system or dark; dark by default) is
at the bottom of every page. 🌗

### 🏠 Applications

The home page, with every app that has reported.

![The applications home](images/applications.png)

- **Filters**, which stack: **Language**, then **Framework**, which offers the frameworks of the
  language you picked; **Max severity**, the worst vulnerability an app has open; and **Attacks**, how
  the attacks on it ended (exploited, all blocked, no attacks). Each value says how many apps it would
  leave.
- **Open vulnerabilities** and **Attacks**, the tiles, add up the apps the filters leave. The total
  opens the Vulnerabilities table on those apps; a severity box, only that severity; the Attacks tile,
  their attack history.
- One card per app: its language and framework, its open vulnerabilities by severity, its top issue,
  and its attacks. The order can be by severity, most attacked, most recent or name.

### 📱 Inside an app

**Overview.** The app's tiles: its open vulnerabilities by severity, its attacks (total, blocked,
exploited and attack vectors) and its endpoints. Below, its attacks over time (24 hours to 30 days,
as a chart or a table) beside its open vulnerabilities, the most severe first.

![An app's overview](images/overview.png)

**Vulnerabilities.** One row per vulnerability, with its severity, the finding, the attacks on it
(how many, and whether they were blocked or got through), the endpoint, and when it was last seen and
first detected, and its status. You can search, filter by severity, rule and status, and sort by any
column. Select rows to change their status together, with a note. Without an app, the table shows
every app's, with an App column; from the home's tiles, it opens on the apps you filtered.

![The vulnerabilities table](images/vulnerabilities.png)

**Attacks.** The attack history: one row per attack vector, with its attempts and whether they were
blocked or got through, the endpoint, and when it was last and first tried. It shows the last 30 days
by default, like the tiles; you can pick 24 hours, 7 days or everything. Attacks have no status of
their own: their vulnerability's triage applies to them (see
[triage](how-it-works.md#triage)).

![The attack history](images/attacks.png)

**Endpoints.** Every route of the app: how many requests ran it, its open vulnerabilities, the attacks
on it and when a request last exercised it. The bar at the top says how many endpoints requests have
run; **Not executed** ones are code the agent has not checked yet. A row with findings opens them in the
Vulnerabilities table. The routes and the request counts come from the agent: it sends the app's
routes when the app starts, and counts the requests each one serves. An app last run with an older
agent has neither, so its table only lists the endpoints with findings, without the Requests column
or the coverage bar; run it again with the current agent to get them.

![The endpoints table](images/endpoints.png)

**Map.** The endpoints on the left, the dangerous calls they reach on the right, grouped by kind
(database, commands, files, network...), and the links between them coloured by state. Hover over a
link to see the finding, click it to open it, and download the map as SVG.

![The map of endpoints and dangerous calls](images/map.png)

**Live.** Reports as the agents send them. It starts empty ("from now"), or shows the last 15 minutes
to 7 days. You can pause it, filter it and search it.

### 🔬 A vulnerability or an attack

Clicking a row opens it over the whole window. Use the arrows to go to the previous or next one, and
`Esc` or the back button to go back to the list. **Copy issue** copies it as Markdown for GitHub or
Jira.

- **A vulnerability** shows the flow (the input, the code, the dangerous call), what reached the call
  with the request's input highlighted, how to fix it, its triage and notes, the attacks on the same
  code, and the technical details with the stack.
- **An attack** shows how it ended, the payload, what it did at the dangerous call, its latest
  attempts, and the vulnerability behind it.

![A vulnerability, over the whole window](images/vulnerability.png)

While you look at an app's overview or attacks, a notification appears when an attack is blocked or
gets through.

### 📦 Export

The export button downloads the findings of the Vulnerabilities table, with its filters, or the
attacks, from the Attacks and Live pages, as SARIF, CSV or JSON.

## 🔗 The API

All of it is JSON. The agents use the `POST` routes; the dashboard, the rest.

| Route | What it does |
|---|---|
| `POST /api/findings` | report findings: one, or a list of up to 1000 (agents) |
| `POST /api/routes` | report an app's routes (agents) |
| `POST /api/hits` | report how many requests each route served (agents) |
| `GET /api/summary` | counts for every app, or for one with `service=` |
| `GET /api/findings` | the findings; `view=vulnerabilities` gives one row per vulnerability with its attacks; filters `service`, `services` (a comma list), `severity`, `rule`, `kind`, `status` and `q`; `sort`, `order`, `limit` |
| `GET /api/findings/<id>` | one finding, with its notes, latest attempts and related findings |
| `PATCH /api/findings/<id>` | change its status (`{"status": "fixed", "note": "..."}`) |
| `POST /api/findings/bulk` | change the status of several (`{"ids": [...], "status": "...", "note": "..."}`) |
| `POST /api/findings/<id>/notes` | add a note |
| `DELETE /api/findings/<id>/notes/<note>` | delete a note |
| `GET /api/activity` | reports over time (`service`, `window`: `1h`, `24h`, `7d`, `30d`) |
| `GET /api/map` | an app's endpoints, the calls they reach and the findings on them (`service`) |
| `GET /api/events` | the latest reports (`service`, `limit`, `since`) |
| `GET /api/stream` | server-sent events: each batch of new reports, as `reports` events |
| `GET /api/export` | the findings as `format=sarif`, `csv` or `json`, with the same filters |
| `DELETE /api/services/<name>` | delete everything about one app |

## 🛠️ Working on the dashboard

The dashboard's source is in `dashboard/`: Vue 3, Vite and Tailwind. You need Node 20.19 or later
(or 22.12 or later).

```sh
cd dashboard
npm install
npm run dev      # serves the dashboard with hot reload, and sends /api to the collector on 127.0.0.1:8800
npm run build    # writes the built dashboard to iast_server/static
```

Keep a collector running on port 8800 while you use `npm run dev`. The built dashboard in
`iast_server/static` is committed, so the collector runs without Node: build it again before you
commit dashboard changes.
