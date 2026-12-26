import signal
import sys

from ._engine import cli


def main() -> None:
    signal.signal(signal.SIGINT, signal.SIG_DFL)  # Ctrl-C ends the program, also inside the engine
    sys.exit(cli(sys.argv[1:]))


if __name__ == "__main__":
    main()
