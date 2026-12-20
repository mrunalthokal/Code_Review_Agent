"""Dashboard charts: health gauge and severity donut (theme aware)."""
import plotly.graph_objects as go

SEV = {"Critical": "#dc2626", "High": "#ea580c", "Medium": "#d97706", "Low": "#2563eb"}
THEME = {"font": "#334155", "sep": "#ffffff"}


def set_theme(dark):
    THEME.update(font="#e5e9f5" if dark else "#334155", sep="#151d36" if dark else "#ffffff")


def _layout(height, margin):
    return dict(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=height, margin=margin,
                font=dict(family="Inter, sans-serif", size=13, color=THEME["font"]))


def gauge(score):
    color = "#16a34a" if score >= 80 else "#d97706" if score >= 50 else "#dc2626"
    fig = go.Figure(go.Indicator(mode="gauge+number", value=score, number={"suffix": "/100", "font": {"size": 32}},
                                 gauge={"axis": {"range": [0, 100]}, "bar": {"color": color, "thickness": 0.3},
                                        "steps": [{"range": [0, 50], "color": "#fee2e2"}, {"range": [50, 80], "color": "#fef3c7"},
                                                  {"range": [80, 100], "color": "#dcfce7"}]}))
    fig.update_layout(**_layout(230, dict(l=25, r=25, t=25, b=5)))
    return fig


def donut(findings, height=230):
    counts = {s: sum(f.severity == s for f in findings) for s in SEV}
    fig = go.Figure(go.Pie(labels=[s for s, n in counts.items() if n], values=[n for n in counts.values() if n], hole=0.6,
                           marker=dict(colors=[SEV[s] for s, n in counts.items() if n], line=dict(color=THEME["sep"], width=3)),
                           textinfo="label+value", sort=False, hovertemplate="%{label}: %{value} (%{percent})<extra></extra>"))
    fig.update_layout(**_layout(height, dict(l=10, r=10, t=10, b=10)), showlegend=False,
                      annotations=[dict(text=f"<b>{len(findings)}</b><br>findings", x=0.5, y=0.5, showarrow=False, font=dict(size=20))])
    return fig
