// ML-KEM-768 (PQClean "ml-kem-768/clean", FIPS 203) on ESP32-S3, Arduino framework.
// Measures: time per operation, peak STACK per operation (fresh task each), heap use.
// NOT yet compiled/run on hardware by me - the C sources were verified on a host (keygen/enc/dec match).
#include <Arduino.h>
#include "esp_timer.h"
extern "C" {
#include "src/mlkem/api.h"
}

#define PK  PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES
#define SK  PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES
#define CT  PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES
#define SS  PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES

static uint8_t pk[PK], sk[SK], ct[CT], ss_a[SS], ss_b[SS];   // static buffers (.bss), not heap
static const uint32_t TASK_STACK = 32768;                      // generous; we measure what is actually used
static const int RUNS = 10;

struct Job { int op; uint32_t stack_used; int rc; SemaphoreHandle_t done; };

static void job_task(void *arg) {
  Job *j = (Job *)arg;
  if (j->op == 0)      j->rc = PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk);
  else if (j->op == 1) j->rc = PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss_a, pk);
  else                 j->rc = PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss_b, ct, sk);
  // High-water mark = minimum free stack ever (bytes on ESP-IDF). Used = size - free.
  j->stack_used = TASK_STACK - uxTaskGetStackHighWaterMark(NULL);
  xSemaphoreGive(j->done);
  vTaskDelete(NULL);
}

static uint32_t run_job(int op, int *rc) {            // fresh task => fresh stack => per-op peak
  Job j = {op, 0, 0, xSemaphoreCreateBinary()};
  xTaskCreate(job_task, "kem", TASK_STACK, &j, 5, NULL);
  xSemaphoreTake(j.done, portMAX_DELAY);
  vSemaphoreDelete(j.done);
  *rc = j.rc;
  return j.stack_used;
}

static void bench_time(int op, const char *name) {    // timing: only the operation itself is timed
  uint64_t total_us = 0;
  for (int i = 0; i < RUNS; i++) {
    uint64_t t0 = esp_timer_get_time();
    if (op == 0)      PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk);
    else if (op == 1) PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss_a, pk);
    else              PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss_b, ct, sk);
    total_us += esp_timer_get_time() - t0;
    vTaskDelay(1);                                     // yield so the watchdog / idle task can run
  }
  Serial.printf("  %-8s mean %.3f ms over %d runs\n", name, total_us / 1000.0 / RUNS, RUNS);
}

static void timing_task(void *arg) {
  bench_time(0, "keygen"); bench_time(1, "encap"); bench_time(2, "decap");
  Serial.printf("  shared secrets match: %s\n", memcmp(ss_a, ss_b, SS) == 0 ? "YES" : "NO");
  xSemaphoreGive((SemaphoreHandle_t)arg);
  vTaskDelete(NULL);
}

void setup() {
  Serial.begin(115200); delay(8000);   // time to open the Serial Monitor
  Serial.printf("Chip: %s  CPU %d MHz\n", ESP.getChipModel(), getCpuFrequencyMhz());
  Serial.printf("sizes: pk=%d sk=%d ct=%d ss=%d\n", PK, SK, CT, SS);
  Serial.printf("Heap free before: %u  (largest block %u)\n", ESP.getFreeHeap(), ESP.getMaxAllocHeap());
  int rc;
  uint32_t s0 = run_job(0, &rc); Serial.printf("keygen: rc=%d peak stack %u bytes\n", rc, s0);
  uint32_t s1 = run_job(1, &rc); Serial.printf("encap : rc=%d peak stack %u bytes\n", rc, s1);
  uint32_t s2 = run_job(2, &rc); Serial.printf("decap : rc=%d peak stack %u bytes\n", rc, s2);
  SemaphoreHandle_t d = xSemaphoreCreateBinary();
  xTaskCreate(timing_task, "tim", TASK_STACK, d, 5, NULL);
  xSemaphoreTake(d, portMAX_DELAY);
  Serial.printf("Heap free after: %u  | min free heap ever: %u\n", ESP.getFreeHeap(), ESP.getMinFreeHeap());
  Serial.println("Static RAM (.data/.bss) = see the compiler's 'Global variables use ...' line.");
}
void loop() {}
