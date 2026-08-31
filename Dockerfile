# Сборка воспроизводима из тега: единственный вход это исходники рядом.
# Никаких скачиваний бинаря в рантайме, никакого curl в образе.
FROM golang:1.22-alpine AS build

# Версия проставляется снаружи, чтобы `pathprobe version` в контейнере
# совпадал с тегом образа, а не говорил "dev".
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

WORKDIR /src

# Модуль без внешних зависимостей: go.sum нет и быть не должно, поэтому
# отдельного слоя `go mod download` тоже нет. Это проверяется в CI.
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
      -ldflags "-s -w \
        -X github.com/vladimirkamayev88/pathprobe/internal/version.Version=${VERSION} \
        -X github.com/vladimirkamayev88/pathprobe/internal/version.Commit=${COMMIT} \
        -X github.com/vladimirkamayev88/pathprobe/internal/version.Date=${DATE}" \
      -o /out/pathprobe ./cmd/pathprobe

# Финальный слой пустой намеренно. Бинарь статический, CGO выключен, корневые
# сертификаты не нужны: TLS-проверка ходит с выключенной валидацией по замыслу,
# а рефлектор агента предъявляет самоподписанный сертификат, который генерирует
# сам. Класть в образ CA-бандл значит заявлять доверие, которого тут нет.
#
# Побочный эффект важнее размера: в образе нет шелла, поэтому `kubectl exec`
# в контейнер не даст интерактивной оболочки, а RCE в этом процессе не находит
# ничего, что можно было бы запустить следующим шагом.
FROM scratch

ARG VERSION=dev
LABEL org.opencontainers.image.title="pathprobe" \
      org.opencontainers.image.description="Диагностика целостности сетевого пути между узлами" \
      org.opencontainers.image.source="https://github.com/vladimirkamayev88/pathprobe" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

COPY --from=build /out/pathprobe /usr/local/bin/pathprobe

# Числовой UID, а не имя: в scratch нет /etc/passwd, а Kubernetes с
# runAsNonRoot умеет проверить только числовое значение.
USER 65532:65532

# Управляющий канал и MTU-респондер делят один номер порта, но разные
# протоколы. Оба должны быть открыты, иначе проверка MTU молча пропадёт.
EXPOSE 8471/tcp
EXPOSE 8471/udp
EXPOSE 8472/tcp

ENTRYPOINT ["/usr/local/bin/pathprobe"]
CMD ["--help"]
