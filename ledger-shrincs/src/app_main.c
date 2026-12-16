/* ZKNOX SHRINCS: APDU loop (from the Ledger app boilerplate, Apache-2.0). */
#include <stdint.h>
#include <string.h>
#include "os.h"
#include "ux.h"
#include "io.h"
#include "globals.h"
#include "sw.h"
#include "menu.h"
#include "dispatcher.h"

shrincs_ram_t G_shrincs;
const internal_storage_t N_storage_real;

void app_main() {
    int input_len = 0;
    command_t cmd;

    io_init();
    ui_menu_main();
    explicit_bzero(&G_shrincs, sizeof(G_shrincs));

    if (N_storage.initialized != N_STORAGE_MAGIC) {
        internal_storage_t storage;
        memset(&storage, 0, sizeof(storage));
        storage.blind_signing_allowed = 0x00;
        storage.initialized = N_STORAGE_MAGIC;
        nvm_write((void *) &N_storage, &storage, sizeof(internal_storage_t));
    }

    for (;;) {
        if ((input_len = io_recv_command()) < 0) {
            return;
        }
        if (!apdu_parser(&cmd, G_io_apdu_buffer, input_len)) {
            io_send_sw(SWO_WRONG_DATA_LENGTH);
            continue;
        }
        if (apdu_dispatcher(&cmd) < 0) {
            return;
        }
    }
}
