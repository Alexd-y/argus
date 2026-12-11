import type { Metadata } from "next";
import PricingPage from "./pricing-page";

export const metadata: Metadata = {
  title: "ARGUS pricing | Svalbard Security",
  description:
    "Clear scope. Transparent Canadian pricing. Explore automated external security assessments and expert-supported ARGUS plans from CA$299 per month.",
};

export default function Page() {
  return <PricingPage />;
}
