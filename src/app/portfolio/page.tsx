import type { Metadata } from "next";
import { Container } from "@/components/ui/Container";
import { Button } from "@/components/ui/Button";
import { ScrollReveal } from "@/components/ui/ScrollReveal";
import { AssetCard } from "@/components/portfolio/AssetCard";
import { portfolio } from "@/data/portfolio";

export const metadata: Metadata = {
  title: "Performance",
  description:
    "Bonomo Capital Group performance and holdings: residential property owned, redeveloped, and operated across Houston, Niagara Falls, and Florida's Scenic 30A.",
  alternates: { canonical: "/portfolio" },
};

// Values are gross, before debt: latest appraisal where available, otherwise
// purchase price. Comparisons are against January 2026. As of January 2027.
type Stat = { label: string; value: string; change?: string; note: string; wide?: boolean };

const headlineStats: Stat[] = [
  { label: "Assets under management", value: "$2.9M", change: "116% vs last year", note: "vs $1.4M, Jan 2026", wide: true },
  { label: "Units", value: "23", change: "64%", note: "vs 14 a year ago, incl. 5 being built" },
  { label: "Properties", value: "7", change: "133%", note: "vs 3 a year ago" },
];

const growthStats: Stat[] = [
  { label: "Acquired in 2026", value: "$1.1M", change: "4 properties", note: "At purchase price" },
  { label: "Units operating", value: "18", change: "29%", note: "vs 14, Jan 2026" },
  { label: "Rooms in development", value: "5", change: "New in 2026", note: "Independence Heights, Houston" },
  { label: "Guest rating", value: "4.89★", note: "155 guest reviews" },
];

function StatCard({ stat }: { stat: Stat }) {
  return (
    <div
      className={`rounded-[6px] border border-hunter/10 bg-white px-4 py-[18px] ${
        stat.wide ? "col-span-2 sm:col-span-1" : ""
      }`}
    >
      <div className="mb-1.5 text-[10px] uppercase tracking-[0.08em] text-muted">
        {stat.label}
      </div>
      <div className="font-display text-[26px] leading-tight text-hunter">
        {stat.value}
      </div>
      {stat.change && (
        <div className="mt-2 text-[12px] font-semibold text-[#1f7a3d]">
          <span aria-label="up">▲</span> {stat.change}
        </div>
      )}
      <div className="mt-1 text-[11px] leading-normal text-muted">{stat.note}</div>
    </div>
  );
}

export default function PerformancePage() {
  return (
    <>
      <section className="py-8 sm:py-14">
        <Container>
          <h1 className="font-display text-[28px] leading-tight text-hunter sm:text-4xl">
            Performance
          </h1>
          <p className="mt-2.5 max-w-xl text-[14px] leading-relaxed text-muted">
            Property we own, redevelop, and hold across Houston, Niagara Falls,
            and Scenic 30A.
          </p>
          <div className="mt-7 grid grid-cols-2 gap-4 sm:grid-cols-3">
            {headlineStats.map((stat) => (
              <StatCard key={stat.label} stat={stat} />
            ))}
          </div>
          <h2 className="mb-4 mt-10 font-display text-[18px] text-hunter">
            Growth and operations
          </h2>
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            {growthStats.map((stat) => (
              <StatCard key={stat.label} stat={stat} />
            ))}
          </div>
          <p className="mt-5 max-w-2xl text-[11px] leading-relaxed text-muted">
            Unaudited, as of January 2027. Values are gross, before debt: latest
            appraisal where available, otherwise purchase price. Past performance
            does not guarantee future results.
          </p>
        </Container>
      </section>

      {/* Asset grid */}
      <section className="pb-16 pt-4 sm:pb-24">
        <Container>
          <h2 className="font-display text-[20px] font-medium text-hunter">
            Holdings
          </h2>

          <ScrollReveal variant="fade-up" delay={120} stagger={100}>
            <div className="mt-3 grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
              {portfolio.map((asset) => (
                <AssetCard key={asset.id} asset={asset} />
              ))}
            </div>
          </ScrollReveal>
        </Container>
      </section>

      {/* Strategy */}
      <section className="border-y border-hunter/10 bg-cream py-20 sm:py-28">
        <Container>
          <div className="grid gap-12 lg:grid-cols-2 lg:gap-20">
            <ScrollReveal>
              <div>
                <p className="eyebrow">Approach</p>
                <h2 className="mt-5 font-display text-3xl font-medium leading-tight tracking-tight text-hunter sm:text-4xl">
                  Buy well. Build carefully. Hold with patience.
                </h2>
              </div>
            </ScrollReveal>
            <ScrollReveal variant="fade-up" delay={120}>
              <div className="space-y-6 text-[16px] leading-relaxed text-muted">
                <p>
                  We acquire residential property in markets we understand,
                  improve it to a standard we would live in ourselves, and hold
                  it as a long-term asset rather than trading it. Some spaces serve
                  long-term tenants; others operate as hospitality-grade
                  short-term rentals. All are managed with the same discipline.
                </p>
                <p>
                  The result is a diversified, income-producing portfolio that
                  compounds over time — and a foundation for the private capital
                  we deploy alongside it.
                </p>
                <div className="flex flex-col gap-3 pt-2 sm:flex-row">
                  <Button href="/invest">Invest With Us</Button>
                  <Button href="/nomo-collection" variant="outline">
                    Book a Stay
                  </Button>
                </div>
              </div>
            </ScrollReveal>
          </div>
        </Container>
      </section>
    </>
  );
}
