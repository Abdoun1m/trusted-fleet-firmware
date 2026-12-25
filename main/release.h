#pragma once
#include <stdbool.h>
/* Checks the release waiting in the "inbox" partition and installs it if it passes.
 * Returns true when a new image is ready and the board should reboot. */
bool release_process_inbox(void);
