# GG Voicemails

A warm, public listening website and private admin area for preserving GG's voicemail recordings.

## Run locally
```sh
npm install
npm start
```
Open http://localhost:3000.

## Deployment
Node service; build command: `npm install`; start command: `npm start`; health check: `/healthz`.

## Planned secure audio setup
The public page will list published recordings only. Admin authentication and upload permissions will be enforced server-side and with Supabase Row Level Security/Storage policies. Do not put a Supabase service-role key in browser code.
