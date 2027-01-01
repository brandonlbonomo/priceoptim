import type { Metadata } from "next";
import type { CSSProperties } from "react";
import Link from "next/link";
import { Instrument_Serif } from "next/font/google";
import { ScrollReveal } from "@/components/ui/ScrollReveal";

const display = Instrument_Serif({ subsets: ["latin"], weight: "400" });

export const metadata: Metadata = {
  title: {
    absolute:
      "Bonomo Capital Group | Investment, Equity and Credit Firm",
  },
  description:
    "Bonomo Capital Group is an investment, equity and credit firm engaged in real estate development and acquisition.",
  alternates: { canonical: "/" },
  openGraph: {
    title: "Bonomo Capital Group | Investment, Equity and Credit Firm",
    description:
      "Bonomo Capital Group is an investment, equity and credit firm engaged in real estate development and acquisition.",
    url: "/",
  },
};

// Units held today, running total by the month each property was acquired.
const growth = [
  { when: "Aug '25", total: 10, name: "Pierce, B Street" },
  { when: "Oct '25", total: 14, name: "Lockwood" },
  { when: "Feb '26", total: 15, name: "Everton" },
  { when: "Jul '26", total: 17, name: "Omega" },
  { when: "Sep '26", total: 18, name: "30A" },
  { when: "Oct '26", total: 23, name: "Independence Heights", building: 5 },
];

const markets = [
  { name: "Houston", units: 12, building: 5 },
  { name: "Niagara Falls", units: 10, building: 0 },
  { name: "30A, Florida", units: 1, building: 0 },
];

const pillars = [
  { title: "Development", text: "We acquire, build and redevelop residential property." },
  { title: "Rentals", text: "A growing short and long-term portfolio in Houston, Niagara Falls and 30A." },
  { title: "Private capital", text: "Private credit and private equity, by introduction, for qualified investors." },
];

const css = `
.gh{min-height:calc(100vh - 7rem);min-height:calc(100svh - 7rem);background:#0F1A30;color:#fff;display:flex;flex-direction:column;padding:44px clamp(18px,5vw,72px) 26px}
.gh h1{font-size:clamp(40px,6vw,88px);line-height:.98;max-width:12em;margin:0;color:#fff!important}
.gh-top{display:flex;justify-content:space-between;align-items:flex-end;gap:24px;flex-wrap:wrap}
.gh-btn{display:inline-block;background:#fff;color:#1C2B4A;border-radius:999px;padding:13px 26px;font-weight:700;font-size:14px;white-space:nowrap}
.gh-chart{flex:1;display:flex;align-items:stretch;gap:clamp(8px,2.2vw,30px);min-height:340px;margin-top:40px}
.gh-col{flex:1;display:flex;flex-direction:column;justify-content:flex-end}
.gh-bar{position:relative;height:calc(var(--h) * (100% - 110px));background:linear-gradient(180deg,#D9BC78,#8C6E2C);border-radius:8px 8px 0 0;transform-origin:bottom;animation:gh-grow 1.3s cubic-bezier(.2,.8,.2,1) var(--d) both}
.gh-bar b{position:absolute;left:0;right:0;bottom:100%;padding-bottom:8px;text-align:center;font-weight:400;font-size:clamp(34px,4.6vw,66px);line-height:1}
.gh-uc{position:absolute;left:0;right:0;top:0;border-radius:8px 8px 0 0;background:repeating-linear-gradient(135deg,#0F1A30 0 5px,transparent 5px 10px);opacity:.6}
.gh-label{display:block;height:58px;border-top:1px solid rgba(255,255,255,.28);padding-top:10px;text-align:center;font-weight:700;font-size:12px;letter-spacing:.08em;text-transform:uppercase}
.gh-label small{display:block;font-weight:500;font-size:11px;letter-spacing:0;text-transform:none;opacity:.65;margin-top:4px}
.gh-cap{font-size:13px;opacity:.65;margin-top:18px}
@keyframes gh-grow{from{transform:scaleY(0)}to{transform:scaleY(1)}}
@media(max-width:640px){.gh-label small{display:none}.gh-label{font-size:10px;letter-spacing:0}.gh-chart{min-height:300px}}
.hm{background:#F7F3EA;color:#1C2B4A;padding:clamp(72px,12vh,150px) 20px;text-align:center}
.hm h2{font-size:clamp(44px,6.5vw,92px);line-height:1;margin:0}
.hm-nums{display:flex;justify-content:center;gap:clamp(30px,9vw,130px);margin-top:54px}
.hm-nums b{display:block;font-weight:400;font-size:clamp(64px,10vw,150px);line-height:1}
.hm-nums span{font-weight:700;font-size:11px;letter-spacing:.18em;text-transform:uppercase;color:#9A7B34}
.hm-mk{max-width:820px;margin:60px auto 0;text-align:left}
.hm-mk>div{display:grid;grid-template-columns:minmax(6.5em,9.5em) 1fr 2em;gap:14px;align-items:center;padding:16px 0}
.hm-mk span{font-size:clamp(24px,3vw,34px)}
.hm-mk i{display:flex;height:16px}
.hm-mk u{display:block;height:100%;background:#1C2B4A;text-decoration:none}
.hm-mk u+u{background:repeating-linear-gradient(135deg,#1C2B4A 0 4px,#c9c3b4 4px 8px)}
.hm-mk b{font-weight:400;font-size:34px;text-align:right}
.hm-lines{max-width:760px;margin:56px auto 0;text-align:left}
.hm-lines>div{display:flex;gap:28px;align-items:baseline;border-top:1px solid #E6E0D4;padding:30px 0}
.hm-lines h3{font-size:36px;min-width:7.5em;margin:0}
.hm-lines p{line-height:1.6;color:#4B5468;margin:0}
@media(max-width:640px){.hm-lines>div{display:block}.hm-lines p{margin-top:8px}}
.hm-band{position:relative;display:block;height:80vh;overflow:hidden;color:#fff;text-align:center}
.hm-band img{width:100%;height:100%;object-fit:cover}
.hm-band div{position:absolute;inset:0;display:flex;flex-direction:column;justify-content:center;align-items:center;background:rgba(10,16,30,.42);padding:20px}
.hm-band p{margin:0 0 12px;font-size:13px;font-weight:600;letter-spacing:.18em;text-transform:uppercase;color:#fff!important}
.hm-band h2{font-size:clamp(48px,7vw,100px);line-height:1;margin:0 0 24px;color:#fff!important}
`;

export default function HomePage() {
  const top = growth[growth.length - 1].total;

  return (
    <>
      <style dangerouslySetInnerHTML={{ __html: css }} />

      <section className="gh">
        <div className="gh-top">
          <h1 className={display.className}>Real estate, acquired and held for the long term.</h1>
          <Link href="/portfolio" className="gh-btn">View the portfolio</Link>
        </div>
        <div
          className="gh-chart"
          role="img"
          aria-label="Units held, cumulative by acquisition month: 10 in August 2025, 14 in October 2025, 15 in February 2026, 17 in July 2026, 18 in September 2026, 23 in October 2026 including 5 under construction"
        >
          {growth.map((g, i) => (
            <div className="gh-col" key={g.when}>
              <div className="gh-bar" style={{ "--h": (g.total / top).toFixed(3), "--d": `${(0.2 + i * 0.14).toFixed(2)}s` } as CSSProperties}>
                <b className={display.className}>{g.total}</b>
                {g.building ? <span className="gh-uc" style={{ height: `${(g.building / g.total) * 100}%` }} /> : null}
              </div>
              <span className="gh-label">
                {g.when}
                <small>{g.name}</small>
              </span>
            </div>
          ))}
        </div>
        <p className="gh-cap">From 10 units to 23. Today&apos;s holdings, by the month acquired. Striped: 5 units under construction.</p>
      </section>

      <section className="hm">
        <ScrollReveal>
          <h2 className={display.className}>We own what we operate.</h2>
          <div className="hm-nums">
            {[["7", "Properties"], ["23", "Units"], ["3", "Markets"]].map(([n, l]) => (
              <div key={l}><b className={display.className}>{n}</b><span>{l}</span></div>
            ))}
          </div>
        </ScrollReveal>
        <ScrollReveal>
          <div className="hm-mk">
            {markets.map((m) => (
              <div key={m.name}>
                <span className={display.className}>{m.name}</span>
                <i>
                  <u style={{ width: `${((m.units - m.building) / 12) * 100}%` }} />
                  {m.building ? <u style={{ width: `${(m.building / 12) * 100}%` }} /> : null}
                </i>
                <b className={display.className}>{m.units}</b>
              </div>
            ))}
          </div>
        </ScrollReveal>
        <div className="hm-lines">
          {pillars.map((p) => (
            <ScrollReveal key={p.title}>
              <div style={{ display: "contents" }}>
                <h3 className={display.className}>{p.title}</h3>
                <p>
                  {p.text}
                  {p.title === "Private capital" ? (
                    <>
                      {" "}
                      <Link href="/invest" className="underline">Speak with the firm</Link>
                    </>
                  ) : null}
                </p>
              </div>
            </ScrollReveal>
          ))}
        </div>
      </section>

      <a className="hm-band" href="https://thenomocollection.com">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="https://thenomocollection.com/static/img/inlet-beach/h02.jpg" alt="The NoMo Collection Beach House" loading="lazy" />
        <div>
          <p>Our affiliate brand</p>
          <h2 className={display.className}>The NoMo Collection</h2>
          <span className="gh-btn">Book a stay</span>
        </div>
      </a>

      {/* JSON-LD structured data — the firm */}
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{
          __html: JSON.stringify({
            "@context": "https://schema.org",
            "@type": "RealEstateAgent",
            name: "Bonomo Capital Group",
            legalName: "Bonomo Capital Group",
            description:
              "Bonomo Capital Group is an investment, equity and credit firm engaged in real estate development and acquisition.",
            url: process.env.NEXT_PUBLIC_BASE_URL || "https://bonomocapital.com",
            areaServed: [
              { "@type": "City", name: "Houston", containedInPlace: { "@type": "State", name: "Texas" } },
              { "@type": "City", name: "Niagara Falls", containedInPlace: { "@type": "State", name: "New York" } },
            ],
          }),
        }}
      />
    </>
  );
}
