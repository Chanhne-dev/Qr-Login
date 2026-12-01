package dev.chanhne.qrlogin.web;

import dev.chanhne.qrlogin.session.AuthSession;
import dev.chanhne.qrlogin.util.Json;

/** HTML for the phone-side pages. Text comes from the language file; all values are escaped. */
final class WebPages {

    private static final String HEAD = "<!doctype html><html lang=\"@LANG@\"><head><meta charset=\"utf-8\">"
            + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            + "<meta name=\"referrer\" content=\"same-origin\"><title>@TITLE@</title><style>"
            + ":root{color-scheme:light dark;--bg:#f5f6f8;--fg:#15171a;--card:#fff;--muted:#6b7280;--accent:#2563eb;--err:#dc2626;--ok:#16a34a}"
            + "@media(prefers-color-scheme:dark){:root{--bg:#0f1115;--fg:#e8eaed;--card:#1a1d23;--muted:#9aa0a6}}"
            + "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}"
            + ".c{background:var(--card);padding:28px;border-radius:14px;width:min(92vw,360px);box-shadow:0 4px 24px rgba(0,0,0,.12);text-align:center}"
            + "h1{font-size:20px;margin:0 0 8px}p{margin:8px 0;color:var(--muted)}b{color:var(--fg)}"
            + ".who{font-size:28px;font-weight:700;margin:6px 0;word-break:break-all}"
            + "input{width:100%;box-sizing:border-box;font-size:28px;letter-spacing:.4em;text-align:center;padding:10px;margin:14px 0;border-radius:10px;border:1px solid var(--muted);background:transparent;color:var(--fg)}"
            + "button{width:100%;padding:12px;border:0;border-radius:10px;background:var(--accent);color:#fff;font-size:16px;cursor:pointer}"
            + "button:disabled{opacity:.5;cursor:default}"
            + ".e{color:var(--err)}.o{color:var(--ok)}"
            + "</style></head><body><div class=\"c\">";
    private static final String TAIL = "</div></body></html>";

    /** Plain JS, no dependencies. @TYPE@ is LOGIN or REGISTER, @T@ the translated texts. */
    private static final String SCRIPT = "(function(){'use strict';"
            + "var TYPE='@TYPE@';var T=@T@;"
            + "var btn=document.getElementById('go'),st=document.getElementById('st');"
            + "function show(m,c){st.textContent=m;st.className=c||'';}"
            + "function toBuf(s){s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4){s+='=';}"
            + "var b=atob(s),a=new Uint8Array(b.length);for(var i=0;i<b.length;i++){a[i]=b.charCodeAt(i);}return a.buffer;}"
            + "function toB64(buf){var a=new Uint8Array(buf),s='';for(var i=0;i<a.length;i++){s+=String.fromCharCode(a[i]);}"
            + "return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}"
            + "function post(url,body){return fetch(url,{method:'POST',headers:{'Content-Type':'text/plain'},body:body||'',cache:'no-store',credentials:'same-origin'})"
            + ".then(function(r){return r.text().then(function(t){var j={};try{j=JSON.parse(t);}catch(e){}"
            + "if(!r.ok){throw new Error(j.error||('Error '+r.status));}return j;});});}"
            + "async function run(){"
            + "if(!window.PublicKeyCredential||!navigator.credentials){show(T.u,'e');return;}"
            + "btn.disabled=true;show(T.w,'');"
            + "try{"
            + "var o=await post(location.pathname+'/options');var pk=o.publicKey;var cred,payload;"
            + "pk.challenge=toBuf(pk.challenge);"
            + "if(TYPE==='REGISTER'){"
            + "pk.user.id=toBuf(pk.user.id);(pk.excludeCredentials||[]).forEach(function(c){c.id=toBuf(c.id);});"
            + "cred=await navigator.credentials.create({publicKey:pk});"
            + "var resp={attestationObject:toB64(cred.response.attestationObject),clientDataJSON:toB64(cred.response.clientDataJSON)};"
            + "if(typeof cred.response.getTransports==='function'){resp.transports=cred.response.getTransports();}"
            + "payload={type:cred.type,id:cred.id,rawId:toB64(cred.rawId),response:resp,clientExtensionResults:{}};"
            + "}else{"
            + "(pk.allowCredentials||[]).forEach(function(c){c.id=toBuf(c.id);});"
            + "cred=await navigator.credentials.get({publicKey:pk});"
            + "var r2={authenticatorData:toB64(cred.response.authenticatorData),clientDataJSON:toB64(cred.response.clientDataJSON),signature:toB64(cred.response.signature)};"
            + "if(cred.response.userHandle){r2.userHandle=toB64(cred.response.userHandle);}"
            + "payload={type:cred.type,id:cred.id,rawId:toB64(cred.rawId),response:r2,clientExtensionResults:{}};"
            + "}"
            + "var res=await post(location.pathname+'/finish',JSON.stringify(payload));"
            + "show(res.message||T.d,'o');btn.style.display='none';"
            + "}catch(e){"
            + "var m=(e&&e.name==='NotAllowedError')?T.c:((e&&e.message)||T.e);"
            + "show(m,'e');btn.disabled=false;}}"
            + "btn.addEventListener('click',function(){run();});"
            + "})();";

    private final WebText text;

    WebPages(WebText text) {
        this.text = text;
    }

    /** Step 1: the in-game code (registration only). {@code errorKey} is a web.* key or null. */
    String confirm(String serverName, String playerName, AuthSession.Type type, String errorKey) {
        boolean reg = type == AuthSession.Type.REGISTER;
        StringBuilder sb = new StringBuilder(head(text.t("web.title-signin")));
        sb.append("<h1>").append(esc(text.t(reg ? "web.h-register-for" : "web.h-signin-to")))
                .append(" <b>").append(esc(serverName)).append("</b></h1>")
                .append("<p>").append(esc(text.t("web.account"))).append(" <b>").append(esc(playerName)).append("</b></p>")
                .append("<p>").append(esc(text.t("web.enter-code"))).append("</p>");
        if (errorKey != null) {
            sb.append("<p class=\"e\">").append(esc(text.t(errorKey))).append("</p>");
        }
        sb.append("<form method=\"post\" autocomplete=\"off\">")
                .append("<input name=\"code\" inputmode=\"numeric\" pattern=\"[0-9]{4}\" maxlength=\"4\" ")
                .append("required autofocus placeholder=\"0000\">")
                .append("<button type=\"submit\">").append(esc(text.t("web.continue"))).append("</button></form>");
        return sb.append(TAIL).toString();
    }

    /** Step 2: the passkey prompt. The script runs under a per-response CSP nonce. */
    String ceremony(String serverName, String playerName, AuthSession.Type type, String nonce) {
        boolean reg = type == AuthSession.Type.REGISTER;
        StringBuilder sb = new StringBuilder(head(text.t(reg ? "web.title-register" : "web.title-signin")));
        sb.append("<h1>").append(esc(text.t(reg ? "web.title-register" : "web.title-signin"))).append("</h1>")
                .append("<div class=\"who\">").append(esc(playerName)).append("</div>")
                .append("<p>").append(esc(serverName)).append("</p>")
                .append("<p>").append(esc(text.t(reg ? "web.hint-register" : "web.hint-signin"))).append("</p>");
        sb.append("<button id=\"go\" type=\"button\">")
                .append(esc(text.t(reg ? "web.btn-register" : "web.btn-signin").replace("{name}", playerName))).append("</button>")
                .append("<p id=\"st\" role=\"status\"></p>")
                .append("<script nonce=\"").append(nonce).append("\">")
                .append(SCRIPT.replace("@TYPE@", reg ? "REGISTER" : "LOGIN").replace("@T@", texts()))
                .append("</script>");
        return sb.append(TAIL).toString();
    }

    /** Result / error page. {@code messageKey} is a web.* key. */
    String result(boolean ok, String messageKey) {
        StringBuilder sb = new StringBuilder(head(text.t(ok ? "web.h-done" : "web.title-failed")));
        sb.append("<h1 class=\"").append(ok ? "o" : "e").append("\">")
                .append(esc(text.t(ok ? "web.h-done" : "web.h-error"))).append("</h1>")
                .append("<p>").append(esc(text.t(messageKey))).append("</p>");
        return sb.append(TAIL).toString();
    }

    private String texts() {
        return "{w:" + Json.quote(text.t("web.js-waiting")) + ",u:" + Json.quote(text.t("web.js-unsupported"))
                + ",c:" + Json.quote(text.t("web.js-cancelled")) + ",e:" + Json.quote(text.t("web.js-error"))
                + ",d:" + Json.quote(text.t("web.js-done")) + "}";
    }

    private String head(String title) {
        return HEAD.replace("@LANG@", esc(text.t("web.html-lang"))).replace("@TITLE@", esc(title));
    }

    static String esc(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&': out.append("&amp;"); break;
                case '<': out.append("&lt;"); break;
                case '>': out.append("&gt;"); break;
                case '"': out.append("&quot;"); break;
                case '\'': out.append("&#39;"); break;
                default: out.append(c);
            }
        }
        return out.toString();
    }
}
