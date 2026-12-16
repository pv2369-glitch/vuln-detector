# Cloud Vulnerability Detector

Scans public GitHub repositories and uses Amazon Bedrock to explain findings from the static analysis worker.

## Development

Python 3.12 and Node.js are required for local tests and frontend development.

```sh
python3 -m unittest discover tests -v
node --test web/tests/api.test.js
```

Start the mock API:

```sh
python3 -m scripts.local_server
```

Submit a test scan from another terminal:

```sh
curl -X POST http://127.0.0.1:8765/scans \
  -H 'Content-Type: application/json' \
  -d '{"repo_url":"https://github.com/example/demo"}'
```

The local API uses in-memory fixtures. It does not clone repositories or call AWS.

Start the frontend:

```sh
cd web
npm ci
npm run dev
```

The dashboard currently uses demo data. Connecting the live API is described in [frontend-handoff.md](docs/frontend-handoff.md).

## Deployment

- [API and worker integration](docs/integration.md)
- [AWS deployment and experiments](docs/deployment.md)

Use us-east-1. Do not commit AWS credentials, API keys, or local environment files.
