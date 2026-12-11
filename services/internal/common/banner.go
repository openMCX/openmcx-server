//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The OpenMCS startup banner, printed by every long-running OpenMCS program (OpenMCS, no 3GPP specification).
package common

import (
	"fmt"
	"os"
)

// ------------------------------------------------------------------------------
// PrintBanner writes the OpenMCS banner naming the program on stderr, as the C++ programs do
// (include/mcx/banner.hpp); stdout stays free for the program's output.
func PrintBanner(program string) {
	fmt.Fprint(os.Stderr, `
  ___                   __  __  ____ ____
 / _ \ _ __   ___ _ __ |  \/  |/ ___/ ___|
| | | | '_ \ / _ \ '_ \| |\/| | |   \___ \
| |_| | |_) |  __/ | | | |  | | |___ ___) |
 \___/| .__/ \___|_| |_|_|  |_|\____|____/
      |_|
`)
	fmt.Fprintf(os.Stderr, "  3GPP Release 19 %s - MCX Services\n\n", program)
}
