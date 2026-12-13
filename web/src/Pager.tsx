export const PAGE_SIZE = 15;

/** Previous / next with a range, for the run tables. Hidden when everything fits on one page. */
export default function Pager({ total, page, onPage, size = PAGE_SIZE }: { total: number; page: number; onPage: (p: number) => void; size?: number }) {
  if (total <= size) return null;
  return (
    <div className="row">
      <button disabled={page === 0} onClick={() => onPage(page - 1)}>Previous</button>
      <span className="small">{page * size + 1}–{Math.min(total, page * size + size)} of {total}, newest first</span>
      <button disabled={(page + 1) * size >= total} onClick={() => onPage(page + 1)}>Next</button>
    </div>
  );
}
