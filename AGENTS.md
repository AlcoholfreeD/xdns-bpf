cmake -B build -DBUILD_TESTING=ON -DXDNS_MODE=HOST && cmake --build build -j4 && ctest --test-dir build --output-on-failure
clang -target bpf -O2 -g -Wall -Wextra -Werror -DXDNS_MODE_GATEWAY=1 -Isrc -I/usr/include -c src/xdns_bpf.c -o build/xdns_bpf_gw.o
