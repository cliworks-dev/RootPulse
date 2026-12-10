FROM debian:bookworm-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server procps iproute2 \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash admin \
 && echo 'admin:admin' | chpasswd \
 && echo 'root:rootpw' | chpasswd
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
