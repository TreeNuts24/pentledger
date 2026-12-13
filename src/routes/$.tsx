import { createFileRoute, Link, notFound } from "@tanstack/react-router";

export const Route = createFileRoute("/$")({
  loader: () => {
    throw notFound();
  },
  head: () => ({
    meta: [{ title: "Not found · Pentledger" }, { name: "robots", content: "noindex" }],
  }),
  notFoundComponent: NotFoundPage,
  component: NotFoundPage,
});

function NotFoundPage() {
  return (
    <div>
      <meta name="robots" content="noindex" />
      <h1 className="text-2xl font-semibold">Page not found</h1>
      <p className="mt-2 text-sm">That address is not part of this report.</p>
      <Link to="/" className="tap mt-4 inline-flex items-center underline">
        Back to the report
      </Link>
    </div>
  );
}
