import { PageLoading } from "@/components/page-boundary";

// Root loading boundary: covers every route segment without a closer one
// (auth pages included) while its chunk/data loads.
export default function Loading() {
  return <PageLoading />;
}
