# API reference

Base path planned by the product specification: `/v1`. No public production
base URL has been configured or verified.

## Implemented endpoint

### `GET /v1/health`

Returns HTTP 200 and JSON when the API process is responding:

```json
{
  "status": "ok",
  "service": "gods-api-one",
  "apiVersion": "v1"
}
```

The response is marked `Cache-Control: no-store`. This is a process liveness
check only: it does not report database, worker, or provider health.

Unimplemented paths return HTTP 404. Methods other than GET on this endpoint
return HTTP 405 with `Allow: GET`. Authentication and all other product API
routes are not implemented.
