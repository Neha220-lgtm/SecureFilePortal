import sys
import pytest

if __name__ == "__main__":
    print("==================================================================")
    print(" Running SecureFilePortal Automated Authentication & Security Tests")
    print("==================================================================")
    args = ["-v", "tests/"] + sys.argv[1:]
    exit_code = pytest.main(args)
    sys.exit(exit_code)
