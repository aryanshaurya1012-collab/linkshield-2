export function getOpenApiSpec(serverOrigin = 'http://localhost:3001') {
  return {
    openapi: '3.0.3',
    info: {
      title: 'LinkShield Threat Intelligence & Forensic URL API',
      version: '4.0.0',
      description:
        'Enterprise phishing detection, live DNS/TLS/RDAP telemetry, threat feed matching, and bulk URL scanning REST API.'
    },
    servers: [{ url: serverOrigin }],
    components: {
      securitySchemes: {
        ApiKeyAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'X-API-Key',
          description: 'Developer API key generated from the LinkShield /developer console (ls_live_...)'
        },
        BearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
          description: 'Clerk session JWT token'
        }
      },
      schemas: {
        ScanRequest: {
          type: 'object',
          required: ['url'],
          properties: {
            url: { type: 'string', example: 'https://github.com' }
          }
        },
        BulkScanRequest: {
          type: 'object',
          required: ['urls'],
          properties: {
            urls: {
              type: 'array',
              maxItems: 50,
              items: { type: 'string' },
              example: ['https://github.com', 'https://cloudflare.com']
            }
          }
        }
      }
    },
    paths: {
      '/api/scan': {
        post: {
          summary: 'Inspect a single URL in real time',
          description: 'Runs SSRF-hardened DNS, TLS, HTTP headers, HTML signals, RDAP domain age, external threat feeds, and heuristic scoring.',
          security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }, {}],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/ScanRequest' }
              }
            }
          },
          responses: {
            200: { description: 'Forensic scan result JSON' },
            400: { description: 'Invalid URL or SSRF blocked target' },
            429: { description: 'Rate limit exceeded' }
          }
        }
      },
      '/api/scan/bulk': {
        post: {
          summary: 'Bulk scan up to 50 URLs (JSON or live SSE stream)',
          description: 'Set Accept: text/event-stream for live SSE progress/result/done events, or application/json for aggregated batch results.',
          security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/BulkScanRequest' }
              }
            }
          },
          responses: {
            200: { description: 'Batch scan results (JSON or text/event-stream SSE)' },
            400: { description: 'Invalid payload or batch > 50 URLs' },
            401: { description: 'Missing or invalid authentication' },
            429: { description: 'Rate limit exceeded' }
          }
        }
      },
      '/api/scans': {
        get: {
          summary: 'List authenticated scan history',
          security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
          parameters: [
            { name: 'q', in: 'query', schema: { type: 'string' }, description: 'Search URL or hostname' },
            { name: 'risk', in: 'query', schema: { type: 'string', enum: ['ALL', 'CRITICAL', 'HIGH', 'SUSPICIOUS', 'CLEAN'] } }
          ],
          responses: {
            200: { description: 'Array of user-owned scan records' },
            401: { description: 'Unauthorized' }
          }
        }
      },
      '/api/stats': {
        get: {
          summary: 'Fetch SOC telemetry statistics',
          security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }, {}],
          responses: {
            200: { description: 'Aggregate counts and threat distribution' }
          }
        }
      },
      '/api/keys': {
        get: {
          summary: 'List API keys for authenticated account',
          security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
          responses: { 200: { description: 'List of API key prefixes and metadata' } }
        },
        post: {
          summary: 'Create a new API key (max 5 active)',
          security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
          responses: { 201: { description: 'Newly generated API key (plaintext shown once)' } }
        }
      },
      '/api/watchlist': {
        get: {
          summary: 'List monitored watchlist domains',
          security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
          responses: { 200: { description: 'Watchlist entries' } }
        },
        post: {
          summary: 'Add domain to scheduled monitoring watchlist',
          security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
          responses: { 201: { description: 'Created watchlist item' } }
        }
      },
      '/api/reports/{shareToken}': {
        get: {
          summary: 'Fetch a public shared forensic report',
          parameters: [
            { name: 'shareToken', in: 'path', required: true, schema: { type: 'string' } }
          ],
          responses: {
            200: { description: 'Public forensic scan report (user identity stripped)' },
            404: { description: 'Report not found or private' }
          }
        }
      }
    }
  };
}
