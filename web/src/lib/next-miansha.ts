// MianSha 文件上传的服务端约束镜像：在读取/编码整个文件之前先校验大小。
export const MIANSHA_MAX_UPLOAD_BYTES = 16 * 1024 * 1024;

export type MianshaUploadIssue = "empty" | "too_large" | null;

/**
 * 后端 write_file 要求非空 base64，解码后最多 16 MiB。
 * 空文件在传输层无法与“漏传 data_base64”区分，因此拒绝而不是清空远端文件。
 */
export function validateMianshaUploadSize(size: number): MianshaUploadIssue {
  if (!Number.isSafeInteger(size) || size <= 0) return "empty";
  if (size > MIANSHA_MAX_UPLOAD_BYTES) return "too_large";
  return null;
}
