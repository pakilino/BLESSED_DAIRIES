# BLESSED DAIRIES LTD MANAGEMENT SYSTEM

Foundation build 0.0.1. Web application, UGX currency.

## Foundation scope
- First-run setup for the initial administrator
- Secure password hashing and cookie-based sessions
- PostgreSQL persistence
- Responsive management dashboard with planned dairy departments
- Staff and access management foundation

Operational workflows (farmers, MCCs, milk reception, production, packing, inventory, dispatch, sales and finance) are staged for separate implementation and approval. Do not enter real operational or financial records into this foundation build.

## Deploy
The BasicDeploy service routes HTTPS traffic to port 8080. The Node service binds to 0.0.0.0:8080 and uses the DATABASE_URL environment variable provided by BasicDeploy.

## First use
Open the public site and create the initial administrator account on the setup screen. Choose a unique password and keep it private.

## Development
Node.js 22+ and PostgreSQL are required. Run npm install then npm start.

Version: 0.0.1
