from setuptools import setup

setup(
    name="seo-audit-mcp-server",
    version="1.0.0",
    description="SEO audit MCP server + CLI for Claude/Cursor: transparent 0-100 on-page score, broken-link and robots/sitemap checks. Pure stdlib, no API keys.",
    author="Fadhlur Rahman",
    url="https://github.com/boyreceipt-beep/seo-audit-mcp-server",
    py_modules=["seo_audit_mcp_server"],
    python_requires=">=3.8",
    entry_points={"console_scripts": ["seo-audit-mcp-server=seo_audit_mcp_server:main"]},
    license="MIT",
)
