# BLESSED DAIRIES LTD MANAGEMENT SYSTEM

Foundation build 0.0.1. Web application, UGX currency.

## Foundation scope
- First-run setup for the initial administrator
- PostgreSQL persistence
- Responsive management dashboard with planned dairy departments
- Staff and access management foundation
- Secure cookie-based sessions, request-origin/CSRF checks, security headers, login/setup rate limits, and audit events
- Password hashing using scrypt (N=32768, r=8, p=3), with compatible verification and automatic upgrade of supported legacy hashes at successful sign-in

Operational workflows (farmers, MCCs, milk reception, production, packing, inventory, dispatch, sales and finance) are staged for separate implementation and approval. Do not enter real operational or financial records into this foundation build until those workflows have been implemented and approved.

## Deploy
The BasicDeploy service routes HTTPS traffic to port 8080. The Node service binds to 0.0.0.0:8080 and uses the `DATABASE_URL` environment variable provided by BasicDeploy. The JWT signing secret is supplied by the deployment environment or stored outside the application source in the persistent `/workspace/.security/` directory. Do not commit secrets, environment files, logs, database exports, or security backups.

## First use
Open the public site and create the initial administrator account on the setup screen. Choose a unique password and keep it private. Existing supported password hashes are upgraded after successful authentication; no password needs to be shared with a developer or placed in source control.

## Development
Node.js 26.x and PostgreSQL are required. Run `npm ci` to install the locked dependencies, then `npm start` to start the service.

Version: 0.0.1
