import reflex as rx
import os


config = rx.Config(
    app_name="dashboard",

    # Reflex backend is internal only.
    backend_host="127.0.0.1",
    backend_port=8082,

    # Nginx will proxy /_rx/* to Reflex.
    backend_path="/_rx",

    # Production: connect through nginx, not direct to backend
    api_url=os.getenv("REFLEX_API_URL", "http://localhost:8080"),

    plugins=[
        rx.plugins.SitemapPlugin(),
        rx.plugins.TailwindV4Plugin(),
        rx.plugins.RadixThemesPlugin(),
    ],
)
