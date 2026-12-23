import { createRootRoute, HeadContent, Outlet, Scripts } from "@tanstack/react-router";
import { AuthProvider } from "@/lib/auth/provider";
import { PreviewHostBridge } from "@/components/preview-host-bridge";
import appCss from "../styles.css?url";

const APP_NAME = "Discombubulator";

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "Discombubulator — Cloudflare Config Rewriter" },
      {
        name: "description",
        content:
          "Rewrite and adapt Cloudflare Pages and Workers configurations for Iranian mobile networks. Generate adjusted configs for MCI and Irancell with a free, browser-based tool.",
      },
      {
        name: "robots",
        content: "index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1",
      },
      { name: "application-name", content: APP_NAME },
      { name: "theme-color", content: "#121410" },
      { property: "og:type", content: "website" },
      { property: "og:site_name", content: APP_NAME },
      { property: "og:title", content: "Discombubulator — Cloudflare Config Rewriter" },
      {
        property: "og:description",
        content:
          "A free browser-based tool to rewrite Cloudflare Pages and Workers configs for MCI and Irancell mobile networks.",
      },
      { name: "twitter:card", content: "summary" },
      { name: "twitter:title", content: "Discombubulator — Cloudflare Config Rewriter" },
      {
        name: "twitter:description",
        content:
          "Rewrite Cloudflare configs for MCI and Irancell with a free browser-based tool.",
      },
    ],
    links: [
      { rel: "icon", type: "image/svg+xml", href: "/favicon.svg" },
      { rel: "stylesheet", href: appCss },
      { rel: "preconnect", href: "https://fonts.googleapis.com" },
      { rel: "preconnect", href: "https://fonts.gstatic.com", crossOrigin: "anonymous" },
      {
        rel: "stylesheet",
        href: "https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,560;9..144,640&family=IBM+Plex+Mono:wght@400;500&family=Outfit:wght@400;500;600&display=swap",
      },
      { rel: "manifest", href: "/__grok/manifest.webmanifest" },
      { rel: "apple-touch-icon", href: "/__grok/icon-180.png" },
    ],
  }),
  component: () => (
    <html lang="en" suppressHydrationWarning>
      <head>
        <HeadContent />
      </head>
      <body>
        <PreviewHostBridge />
        <AuthProvider>
          <Outlet />
        </AuthProvider>
        <Scripts />
      </body>
    </html>
  ),
});
