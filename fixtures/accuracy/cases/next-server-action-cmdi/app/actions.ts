'use server';
import { execSync } from 'child_process';
export async function convert(file: string) {
  execSync('convert ' + file + ' out.png'); // @vuln cmdi
}
