DATA_PLANE_DIR = src/data_plane

# Dynamically fetch the multiarch path (for Ubuntu/Debian, e.g., x86_64-linux-gnu)
MULTIARCH := $(shell gcc -print-multiarch)

BPF_CFLAGS := -O2 -g -Wall -Wextra -target bpf -D__TARGET_ARCH_x86 -I/usr/include/$(MULTIARCH)
ifeq ($(DEBUG),1)
BPF_CFLAGS += -DDEBUG_XDP
endif

.PHONY: all debug clean test observability observability-demo

all: $(DATA_PLANE_DIR)/filter.o

debug:
	$(MAKE) DEBUG=1 all

$(DATA_PLANE_DIR)/filter.o: $(DATA_PLANE_DIR)/filter.c $(DATA_PLANE_DIR)/headers.h
	@echo "🛠️  Compiling AOT (CO-RE) for XDP Data Plane..."
	clang $(BPF_CFLAGS) -c $< -o $@
	@echo "✅ Successfully generated BPF object: $@"

clean:
	rm -f $(DATA_PLANE_DIR)/filter.o

test:
	python3 -m pytest -v

observability:
	docker compose -f docker-compose.observability.yml -f docker-compose.linux.yml up -d

observability-demo:
	docker compose -f docker-compose.observability.yml --profile demo up -d
