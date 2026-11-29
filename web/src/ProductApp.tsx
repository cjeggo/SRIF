import { Application } from "./api";

// Product names are free text, so "Product-A" and "product-a" are the same product: compare ignoring case, show the first spelling.
export const sameProduct = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
export const productsOf = (apps: Application[]) => {
  const seen = new Map<string, string>();
  apps.forEach((a) => a.product && !seen.has(a.product.toLowerCase()) && seen.set(a.product.toLowerCase(), a.product));
  return [...seen.values()].sort();
};

// The one filter pair used on every screen: pick a product, then an application within it.
export default function ProductApp({ apps, product, appId, onChange }: {
  apps: Application[]; product: string; appId: string; onChange: (product: string, appId: string) => void;
}) {
  return (
    <>
      <select value={product} onChange={(e) => onChange(e.target.value, "")}>
        <option value="">All products</option>{productsOf(apps).map((p) => <option key={p}>{p}</option>)}
      </select>
      <select value={appId} onChange={(e) => onChange(product, e.target.value)}>
        <option value="">{product ? `All ${product} applications` : "All applications"}</option>
        {apps.filter((a) => !product || sameProduct(a.product, product)).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
      </select>
    </>
  );
}
