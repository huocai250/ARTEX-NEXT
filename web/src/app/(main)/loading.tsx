import { PageLoading } from "@/components/page-boundary";

// Loading boundary inside the main shell: route transitions keep the sidebar
// mounted and only swap the content area for this skeleton.
export default function Loading() {
  return <PageLoading />;
}
