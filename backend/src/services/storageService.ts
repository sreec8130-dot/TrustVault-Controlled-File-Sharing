import crypto from "node:crypto";
import { Readable } from "node:stream";
import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { getEnv } from "../config/env.js";

let supabaseAdminClient: SupabaseClient | null = null;

function getSupabaseStorageClient(): SupabaseClient {
  if (!supabaseAdminClient) {
    const env = getEnv();
    supabaseAdminClient = createClient(env.SUPABASE_URL, env.SUPABASE_SECRET_KEY, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false,
      },
    });
  }
  return supabaseAdminClient;
}

export function resetStorageClientForTests(): void {
  supabaseAdminClient = null;
}

/**
 * Generates an unpredictable, server-controlled object key.
 * Never embeds user-supplied filenames or paths.
 */
export function generatePrivateObjectKey(): string {
  const datePrefix = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const uuid = crypto.randomUUID();
  const entropy = crypto.randomBytes(16).toString("hex");
  return `vault/${datePrefix}/${uuid}-${entropy}`;
}

/**
 * Uploads file bytes into the private Supabase Storage bucket.
 * Never creates public URLs or signed URLs.
 */
export async function putPrivateObject(params: {
  objectKey: string;
  body: Buffer;
  contentType: string;
  sha256Checksum: string;
}): Promise<void> {
  const env = getEnv();
  const client = getSupabaseStorageClient();

  const { error } = await client.storage
    .from(env.SUPABASE_BUCKET)
    .upload(params.objectKey, params.body, {
      contentType: params.contentType,
      upsert: false,
      cacheControl: "no-store",
    });

  if (error) {
    throw new Error(`Private Supabase upload failed: ${error.message}`);
  }
}

/**
 * Downloads raw file bytes server-side from the private Supabase Storage bucket.
 */
export async function getPrivateObjectBuffer(objectKey: string): Promise<Buffer> {
  const env = getEnv();
  const client = getSupabaseStorageClient();

  const { data, error } = await client.storage
    .from(env.SUPABASE_BUCKET)
    .download(objectKey);

  if (error || !data) {
    throw new Error(
      `Private Supabase download failed: ${error?.message ?? "Object missing"}`
    );
  }

  return Buffer.from(await data.arrayBuffer());
}

/**
 * Downloads file bytes server-side from the private Supabase Storage bucket
 * and returns a Node Readable stream for authenticated backend streaming.
 */
export async function getPrivateObjectStream(objectKey: string): Promise<Readable> {
  const buffer = await getPrivateObjectBuffer(objectKey);
  return Readable.from(buffer);
}

/**
 * Permanently removes an object from the private Supabase Storage bucket.
 */
export async function deletePrivateObject(objectKey: string): Promise<void> {
  const env = getEnv();
  const client = getSupabaseStorageClient();

  const { error } = await client.storage
    .from(env.SUPABASE_BUCKET)
    .remove([objectKey]);

  if (error) {
    throw new Error(`Private Supabase delete failed: ${error.message}`);
  }
}
