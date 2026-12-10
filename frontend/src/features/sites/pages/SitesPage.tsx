import { useEffect, useState } from "react";
import type { Usuario } from "../../../shared/api/auth";
import { listWebsites, registerWebsite, type Website } from "../../../shared/api/websites";
import { theme } from "../../../shared/styles/theme";

const c = theme.colors;
const card: React.CSSProperties = { background: c.surface, border: `1px solid ${c.border}`, borderRadius: 14, boxShadow: "0 4px 16px rgba(16,24,40,.04)" };
const LABS = ["http://testphp.vulnweb.com/", "http://testasp.vulnweb.com/", "http://testaspnet.vulnweb.com/", "http://testhtml5.vulnweb.com/"];
const DEMO: Website[] = LABS.slice(0, 3).map((url, id) => ({ id, url, user_id: 0, verification_status: "verified", verification_method: "demo", verified_at: new Date().toISOString(), is_active: true, created_at: new Date().toISOString() }));

export default function Sites({ readOnly = false, currentUser }: { readOnly?: boolean; currentUser: Usuario | null }) {
  const [sites, setSites] = useState<Website[]>(readOnly ? DEMO : []);
  const [url, setUrl] = useState(LABS[0]);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [saving, setSaving] = useState(false);
  const refresh = async () => { if (!readOnly) setSites(await listWebsites()); };

  useEffect(() => { void refresh().catch((reason) => setError(reason instanceof Error ? reason.message : "No fue posible cargar los sitios.")); }, [readOnly, currentUser?.id]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault(); setSaving(true); setError(""); setMessage("");
    try {
      const result = await registerWebsite(url);
      if (result.website.verification_status === "verified") setMessage("Laboratorio autorizado. Ya puedes ejecutar los cinco scanners.");
      else setMessage("Sitio registrado como pendiente. Puedes ejecutar Headers y SSL/TLS; los laboratorios sugeridos habilitan los cinco scanners.");
      await refresh();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "No fue posible registrar el laboratorio."); }
    finally { setSaving(false); }
  };

  return <main className="responsive-page" style={{ flex: 1, padding: "36px 44px 48px", background: c.background, color: c.text }}>
    <header style={{ marginBottom: 24 }}><h1 style={{ margin: 0, fontSize: 30 }}>Sitios web</h1><p style={{ color: c.muted, margin: "6px 0 0" }}>{readOnly ? "Datos de demostración" : "Laboratorios autorizados para tus análisis"}</p></header>
    {!readOnly && <form onSubmit={submit} style={{ ...card, padding: 22, marginBottom: 20, display: "grid", gap: 14 }}>
      <div><strong>Agregar sitio o laboratorio</strong><p style={{ color: c.muted, margin: "5px 0 0", fontSize: 13 }}>Escribe una URL o selecciona una sugerencia. Los laboratorios oficiales quedan listos inmediatamente.</p></div>
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        <input type="url" list="vulnhunter-labs" required value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://sitio-autorizado.cl" style={{ flex: "1 1 390px", padding: "11px 12px", border: `1px solid ${c.border}`, borderRadius: 9, background: "white" }} />
        <datalist id="vulnhunter-labs">{LABS.map((lab) => <option value={lab} key={lab} />)}</datalist>
        <button type="submit" disabled={saving} style={{ border: 0, borderRadius: 9, padding: "11px 18px", background: c.primary, color: "white", fontWeight: 700, cursor: "pointer" }}>{saving ? "Registrando…" : "+ Registrar sitio"}</button>
      </div>
    </form>}
    {error && <div role="alert" style={{ color: c.severity.critical, background: "#FEF2F2", border: "1px solid #FECACA", padding: 12, borderRadius: 9, marginBottom: 16 }}>{error}</div>}
    {message && <div role="status" style={{ color: "#166534", background: "#F0FDF4", border: "1px solid #BBF7D0", padding: 12, borderRadius: 9, marginBottom: 16 }}>{message}</div>}
    <section className="responsive-table-card" style={card}>
      <div style={{ display: "flex", justifyContent: "space-between", padding: "20px 22px 16px" }}><strong>Dominios registrados</strong><span style={{ color: c.muted }}>{sites.length} sitios</span></div>
      {sites.length === 0 ? <div style={{ padding: 36, textAlign: "center", color: c.muted, borderTop: `1px solid ${c.border}` }}>Aún no has registrado laboratorios.</div> : <div>{sites.map((site) => <article key={site.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 16, padding: "16px 22px", borderTop: `1px solid ${c.border}`, flexWrap: "wrap" }}><div><strong>{new URL(site.url).hostname}</strong><div style={{ color: c.muted, fontSize: 12, marginTop: 3 }}>{site.url}</div></div><span style={{ padding: "5px 10px", borderRadius: 999, background: site.verification_status === "verified" ? "#ECFDF3" : "#FFF7ED", color: site.verification_status === "verified" ? "#027A48" : "#B54708", fontSize: 12, fontWeight: 700 }}>{site.verification_status === "verified" ? "✓ Listo · 5 scanners" : "Pendiente"}</span></article>)}</div>}
    </section>
  </main>;
}
