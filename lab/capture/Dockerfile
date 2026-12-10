FROM alpine:3.20
RUN apk add --no-cache tcpdump
CMD ["sh", "-c", "tcpdump -i ${IFACE} -w /pcaps/${RUN_ID}.pcap"]
