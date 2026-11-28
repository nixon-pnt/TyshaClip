"""Local session initialization. No account, login, token, or remote service."""
import streamlit as st


def run():
    st.session_state["authenticated"] = True
    st.session_state["user_name"] = "LOCAL"
    st.session_state["user_plan"] = "local"
    url_lang = st.query_params.get("lang")
    if url_lang in ("es", "en"):
        st.session_state["language"] = url_lang


def render_topbar():
    st.caption("TyshaClip Local · Whisper + Ollama · Free, no accounts or credits" if st.session_state.get("language", "en") == "en" else "TyshaClip Local · Whisper + Ollama · Sin cuentas ni créditos")
