# Dayzero · Proof of Work portal

The public VEXReach web project now hosts a standalone student-to-team experience, with a
reviewable Proof of Work profile demo. It remains in `frontend/vexreach-web` so the existing
Vercel project and root-directory setting can be reused. The API client and sample data are in
`src/lib/api.ts` and `src/lib/mock-data.ts`; UI components do not own backend profile data.

## Run locally

```powershell
cd frontend/vexreach-web
npm ci
Copy-Item .env.example .env.local
npm run dev
```

Open `http://localhost:3000`. Mock mode is on with `NEXT_PUBLIC_USE_MOCKS=true` and does not need
a backend. Demo registration returns a preview response and does not persist contact details.

## Live API

Set `NEXT_PUBLIC_USE_MOCKS=false` and `NEXT_PUBLIC_API_URL` to the portal API origin. The client
expects:

| Method | Path | Response |
|---|---|---|
| `GET` | `/api/profile/:handle` | `PortalProfile` JSON (see `src/lib/types.ts`) |
| `GET` | `/api/work?category=:filter` | `WorkProject[]` JSON |
| `GET` | `/api/testimonials` | `Testimonial[]` JSON |
| `POST` | `/api/register` | body `{ "name": "...", "email": "...", "intent": "student" \| "hiring" }`; response `{ "id": "...", "message": "..." }` |

`NEXT_PUBLIC_API_URL` is public browser configuration; never put API keys, database passwords,
or other secrets in `NEXT_PUBLIC_*`. Requests run in the browser in live mode, so configure API
CORS to allow the exact frontend origin, `GET`/`POST`/`OPTIONS`, and the `Content-Type` header.
Validate and rate-limit registration on the backend; browser validation is only a UX aid.

Profile and project requests show loading skeletons. API errors are visible with a retry action,
and `src/app/error.tsx` provides the route error boundary. `src/app/p/[handle]` is a shareable
profile route that uses the same API client and mock/live behavior.

## Environment presets

`.env.example` contains local, staging, and production examples. Local values go in `.env.local`.
Configure staging and production values in the Vercel project settings. `NEXT_PUBLIC_*` values are
compiled into the browser bundle, so changing them requires a redeploy.

## Deploy to the existing Vercel project

1. Keep the existing repository connection and set **Root Directory** to `frontend/vexreach-web`.
2. Keep the detected Next.js build defaults (`npm run build`).
3. For an immediate demo, set `NEXT_PUBLIC_USE_MOCKS=true`.
4. For a live backend, set `NEXT_PUBLIC_USE_MOCKS=false`, configure `NEXT_PUBLIC_API_URL` with
   the API HTTPS origin, add the Vercel origin to API CORS, and redeploy.
5. Verify `/`, `/p/you`, the registration dialog, and the profile filters.

The Three.js particle canvas caps device pixel ratio at 2, pauses via `IntersectionObserver`
outside the journey section, and disposes geometries, materials, and listeners. It uses a static
CSS fallback when WebGL is unavailable or reduced motion is preferred.

## Checks

```powershell
npm run typecheck
npm run build
```
