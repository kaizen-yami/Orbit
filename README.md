# Orbit — organisation task board

Orbit is a responsive task board for small organisations. One account can create multiple boards and join boards from invitations. It includes custom task categories, a To do / In progress / Completed board, creator and assignee attribution, task comments, due dates and priority, start/completion timestamps, admin CSV export, member roles, invitation links, and workspace background choices.

## Run locally

Requires Node.js 18 or newer. MongoDB Atlas storage uses the official MongoDB Node.js driver; `npm install` installs it. Local development can still use the JSON file store without setting `MONGODB_URI`.

```sh
cd WhereAreWe
npm start
```

Open <http://localhost:3000>. Create an account, then create a board. Its creator is its owner. Use the board name selector below the Orbit logo to switch boards or create another one. From **Invite people**, generate a link and share it with the intended member. New users create their account from that link; existing accounts can join additional boards from an invite. Invite links expire after 30 days. Regenerating a link invalidates the previous one.

Set `PORT` to change the listening port. With no `MONGODB_URI`, Orbit uses a local JSON file. Set `ORBIT_DATA_DIR` to change its location; the default is `WhereAreWe/data/orbit.json`. With `MONGODB_URI`, Orbit stores application state in the configured MongoDB database instead. `MONGODB_DB_NAME` is optional and defaults to `orbit`.

The earlier browser-only prototype data is not imported automatically. Create accounts and workspaces in the server-backed version; avoid copying plaintext passwords from browser storage into the server database.

## Free test deployment: Render + MongoDB Atlas

Orbit serves its frontend and API from the same Node web service. Set `MONGODB_URI` to use Atlas, so user and task data does not depend on Render's temporary filesystem. Render's free service can connect to an external database, though it spins down after 15 idle minutes and may take about a minute to wake. Render also notes that an unusually high volume of outbound traffic to external databases can suspend a free service. See [Render's free instance limits](https://render.com/docs/free).

1. Create a free MongoDB Atlas cluster and a **database user** for Orbit. In Atlas, use **Connect → Drivers → Node.js** to get the connection string. Atlas's free cluster currently has a 512 MB storage limit; see its [free cluster limits](https://www.mongodb.com/docs/atlas/reference/free-shared-limitations/).
2. In Atlas **Network Access**, allow the Render service's outbound IP ranges. In Render, open the service's **Connect → Outbound** panel and add each listed CIDR range to Atlas's IP access list. Render uses shared regional ranges unless you pay for dedicated outbound IPs; [Render documents how to find them](https://render.com/docs/outbound-ip-addresses). Avoid `0.0.0.0/0` if possible: it allows connection attempts from any IP, so use a strong, unique database password if you temporarily choose it for a throwaway test. [Atlas warns about open IP ranges](https://www.mongodb.com/docs/atlas/security/ip-access-list/).
3. Push the `WhereAreWe` folder to a GitHub repository. It can be the repository root or a subfolder in a larger repository.
4. In Render, choose **New → Web Service**, connect the repository, and select the branch to deploy.
5. If the app is in a larger repository, set **Root Directory** to `WhereAreWe`. Set **Runtime** to Node, **Build Command** to `npm install`, and **Start Command** to `npm start`. Select the **Free** service plan.
6. In Render's **Environment** settings, add:

   ```text
   NODE_ENV=production
   MONGODB_URI=mongodb+srv://<database-user>:<database-password>@<cluster-host>/orbit?retryWrites=true&w=majority
   MONGODB_DB_NAME=orbit
   ```

   Replace the URI placeholders with the connection string Atlas provides. If your database password contains reserved URI characters, URL encode them or create a password that avoids those characters. Keep the URI in Render's secret environment settings; never commit it to Git. Render supplies `PORT` automatically.

7. Deploy. Open the `onrender.com` URL shown on the service page, create an account and workspace, then test invites from a private window or a different browser. The app uses HTTPS and sets its session cookie as `Secure` when `NODE_ENV=production`.

The built-in `onrender.com` address is enough for testing; a custom domain is optional. Render provides a public service URL and HTTPS. See [Render web services](https://render.com/docs/web-services). MongoDB's official Node driver connects using the Atlas connection URI; see [MongoDB's Node.js connection guide](https://www.mongodb.com/docs/drivers/node/current/connect/mongoclient/).

Atlas Free clusters have limited storage and throughput and can pause after 30 days with no connections. Render free services sleep after 15 minutes idle. This setup is intended for a low-traffic test, not production. If you switch back to JSON storage on Render, data will be lost whenever the free service restarts or redeploys because free services have no persistent disk.

## Server and security

- `server.js` uses Node's built-in HTTP server. It writes to an atomically replaced JSON file locally, or to MongoDB when `MONGODB_URI` is set.
- Passwords are hashed with Node `scrypt` and a random per-account salt. Password policy is checked on the server: at least 10 characters, upper and lower case, a number, and a symbol. Sign-in and account creation have per-process IP rate limits.
- Sign-in issues a random session cookie marked `HttpOnly` and `SameSite=Strict`. Only a SHA-256 digest of the session token is persisted. Production mode also marks the cookie `Secure`; serve the app over HTTPS in production.
- Invite codes are generated with a cryptographic random generator. Only their hashes are stored. Joining by code is validated on the server, invite creation/revocation is admin-only, and each invite expires after 30 days. Regeneration replaces the active hash, so prior links stop validating.
- Workspace membership, task access, roles, assignment changes, account deletion, and CSV export are checked on the server. Owners and admins can export CSV; members cannot change roles or invite people. CSV includes the creator and assignee, plus the person and timestamp for task start and completion.
- Account deletion removes the user from all boards. Ownership transfers to an existing member when possible; an owner-only board is deleted. Existing task/comment history retains the deleted user's display name.
- State-changing API requests must come from the same origin. The session cookie is not readable by frontend JavaScript.

## API outline

- `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `POST /api/workspace`, `GET/PATCH /api/workspace`, `GET /api/workspaces`, `POST /api/workspace/select`
- `GET /api/invites/:code`, `POST /api/invites/:code/accept`, `POST /api/workspace/invite`, `POST /api/workspace/invite/rotate`, `DELETE /api/workspace/invite`
- `PATCH /api/workspace/members`, `POST /api/tasks`, `PATCH/DELETE /api/tasks/:id`, `GET/POST /api/tasks/:id/comments`, `DELETE /api/tasks/:id/comments/:commentId`
- `GET /api/export.csv`, `DELETE /api/account`

## Current storage boundary

The local JSON file provides durable single-server storage. The Atlas adapter currently stores the app's full state in one MongoDB document and replaces that document after writes, which is simple for this prototype but limits scaling and concurrent writers. MongoDB limits each BSON document to 16 MiB, so move to separate collections for users, workspaces, tasks and sessions before the app grows or handles concurrent production traffic. The app also lacks password reset, email verification and account recovery. Keep local `data/orbit.json` and the Atlas URI private; the JSON file contains password hashes and workspace data.

Workspace background photography and hosted fonts come from Unsplash and Google Fonts, so those visual assets require an internet connection.
