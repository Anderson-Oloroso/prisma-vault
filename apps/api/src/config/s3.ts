import { S3Client } from '@aws-sdk/client-s3';
import { getEnv } from './env.js';

let s3Instance: S3Client | null = null;

export function getS3Client(): S3Client {
  if (!s3Instance) {
    const env = getEnv();
    s3Instance = new S3Client({
      region: env.S3_REGION,
      endpoint: env.S3_ENDPOINT,
      forcePathStyle: env.S3_FORCE_PATH_STYLE,
      credentials: {
        accessKeyId: env.S3_ACCESS_KEY_ID,
        secretAccessKey: env.S3_SECRET_ACCESS_KEY
      }
    });
  }
  return s3Instance;
}
