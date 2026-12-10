FROM rockylinux/rockylinux:9
RUN dnf -y install openssh-server procps-ng iproute dnf-plugins-core \
 && dnf clean all \
 && ssh-keygen -A \
 && useradd -m admin \
 && echo 'admin:admin' | chpasswd \
 && echo 'root:rootpw' | chpasswd
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
