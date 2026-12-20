# Hosting the landing page

To host it on Cloudflare Pages straight from this repo:

1. In Cloudflare, go to **Workers & Pages**, then **Create**, then **Pages**, then **Connect to Git**, and pick this repository.
2. Set **Framework preset** to `None`, leave the **Build command** empty, and set **Build output directory** to `site`.
3. Click **Save and Deploy**. Every push to `master` redeploys it.

`wrangler.toml` and `site/_headers` already carry the output directory, cache rules and security headers. To preview locally, serve the `site/` folder with any static file server.
