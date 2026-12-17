import JSZip from 'jszip';
import fs from 'node:fs/promises';
import path from 'node:path';

const EXCLUDED_DIRS = new Set(['node_modules', 'dist', '.git', '.vite', 'exports']);
const EXCLUDED_FILES = new Set([
  'webguard.db',
  'webguard.db-wal',
  'webguard.db-shm',
  'webguard-complete-project.zip',
  'firebase-applet-config.json',
  'walkthrough.md',
]);

function isSensitiveOrRuntimeFile(name: string): boolean {
  if (EXCLUDED_FILES.has(name)) return true;
  if (name.startsWith('.env') && name !== '.env.example') return true;
  if (/\.(db|db-wal|db-shm|sqlite|sqlite3|key|pem|p12)$/i.test(name)) return true;
  return false;
}

async function collectFiles(dir: string, rootDir: string, zip: JSZip): Promise<number> {
  let count = 0;
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (EXCLUDED_DIRS.has(entry.name) || isSensitiveOrRuntimeFile(entry.name)) continue;
    const fullPath = path.join(dir, entry.name);
    const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
    if (entry.isDirectory()) {
      count += await collectFiles(fullPath, rootDir, zip);
    } else if (entry.isFile()) {
      const content = await fs.readFile(fullPath);
      zip.file(`webguard/${relPath}`, content);
      count += 1;
    }
  }
  return count;
}

export async function generateProjectZipBuffer(): Promise<{ buffer: Buffer; fileCount: number; outputPath: string }> {
  const rootDir = process.cwd();
  const zip = new JSZip();
  const fileCount = await collectFiles(rootDir, rootDir, zip);
  const buffer = await zip.generateAsync({
    type: 'nodebuffer',
    compression: 'DEFLATE',
    compressionOptions: { level: 6 },
  });

  const exportsDir = path.join(rootDir, 'exports');
  await fs.mkdir(exportsDir, { recursive: true });
  const outputPath = path.join(exportsDir, 'webguard-complete-project.zip');
  await fs.writeFile(outputPath, buffer);

  return { buffer, fileCount, outputPath };
}
