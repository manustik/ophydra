FROM alpine:3.20

RUN apk add --no-cache openssh-server openssh-keygen shadow \
    && adduser -D -s /bin/sh labuser \
    && adduser -D -s /bin/sh labadmin \
    && echo 'labuser:labpass' | chpasswd \
    && echo 'labadmin:labsecret' | chpasswd \
    && mkdir -p /run/sshd /var/empty \
    && chmod 0755 /var/empty \
    && rm -f /etc/ssh/ssh_host_* \
    && ssh-keygen -A

COPY sshd_config /etc/ssh/sshd_config

EXPOSE 22

CMD ["/usr/sbin/sshd", "-D", "-e"]
