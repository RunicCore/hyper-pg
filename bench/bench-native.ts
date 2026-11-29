import { env } from '@hyperts/sys/process'
import { runBenchmark } from './bench.ts'

const url = env['PG_URL'] ?? 'postgres://postgres:hyperpg_secret@127.0.0.1:15432/hyperpg_test?sslmode=disable'
await runBenchmark(url)
