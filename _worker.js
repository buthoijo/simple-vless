{
  "name": "subconverter",
  "version": "1.0.0",
  "description": "A subconverter project to allow deployed applications to cloudflare pages and workers to be accessed via a custom domain.",
  "main": "subconverter",
  "scripts": {
    "deploy": "wrangler deploy",
    "build": "wrangler deploy --dry-run",
    "dev": "wrangler dev --remote"
  },
  "author": "",
  "license": "ISC",
  "devDependencies": {
    "@cloudflare/workers-types": "^4.20260702.1",
    "wrangler": "^4.169.0"
  }
}
