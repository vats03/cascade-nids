"""Streamlit Community Cloud wrapper for the static Detection Explorer.

Embeds index.html, style.css, and app.js with data.json inlined.
Deploy: share.streamlit.io -> New app -> main file `demo/streamlit_app.py`.
"""

from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

HERE = Path(__file__).resolve().parent

st.set_page_config(page_title="cascade-nids Detection Explorer", page_icon="🛡️", layout="wide")
# Trim Streamlit chrome so the embedded site gets the full width.
st.markdown(
    "<style>#MainMenu{visibility:hidden} footer{visibility:hidden} header{visibility:hidden}"
    "div.block-container{padding:0rem !important;max-width:100% !important}</style>",
    unsafe_allow_html=True,
)

html = (HERE / "index.html").read_text()
css = (HERE / "style.css").read_text()
js = (HERE / "app.js").read_text()
data = (HERE / "data.json").read_text().replace("</", "<\\/")  # keep any "</script>" in data safe

html = html.replace('<link rel="stylesheet" href="style.css" />', f"<style>{css}</style>")
inline = f"<script>window.__DEMO_DATA__ = {data};</script>\n<script>{js}</script>"
html = html.replace('<script src="app.js"></script>', inline)

components.html(html, height=1500, scrolling=True)
