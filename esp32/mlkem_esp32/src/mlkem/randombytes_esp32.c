/* Random number source required by PQClean (declared in randombytes.h as PQCLEAN_randombytes). */
#include <stdint.h>
#include <stddef.h>
#if __has_include("esp_random.h")
#include "esp_random.h"
#else
#include "esp_system.h"
#endif
#include "randombytes.h"

int randombytes(uint8_t *output, size_t n)   /* macro maps this name to PQCLEAN_randombytes */
{
    esp_fill_random(output, n);
    return 0;
}
