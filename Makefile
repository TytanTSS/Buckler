.PHONY: docker-image-build-debian10 docker-build-debian10 docker-image-rebuild-debian10 build buckler exporter

build: buckler exporter_build

buckler:
	rm -rf build
	cmake -B build -S .
	cmake --build build

exporter:
	go build -o build/bin/buckler_exporter ./cmd/buckler_exporter

gen:
	go generate ./...

# Docker Build Debian 10
DEBIAN10_IMAGE_NAME = $(DOCKER_REGISTRY)/debian-10_buckler

docker-image-build-debian10:
	docker build --platform linux/amd64 --network=host -f Dockerfile.deb10 -t $(DEBIAN10_IMAGE_NAME) .
docker-build-debian10: docker-image-build-debian10
	docker run --rm -v "$(shell pwd):/app" $(DEBIAN10_IMAGE_NAME) sh -c  "rm -rf build && cmake -B build -S . && cmake --build build"

docker-image-rebuild-debian10:
	docker build --no-cache -f Dockerfile.debian10 -t $(DEBIAN10_IMAGE_NAME) .