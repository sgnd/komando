# A disposable SSH server with a two-factor login, for the login checks
# (checks/login.sh): the password, then a one-time code from an
# authenticator app (TOTP), both asked through keyboard-interactive.
# The TOTP secret is the lab's own, not anyone's account. Never use in production.
FROM debian:13-slim
RUN apt-get update -q && apt-get install -y -q --no-install-recommends \
      openssh-server libpam-google-authenticator \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd \
    && useradd -m -s /bin/bash agent && echo 'agent:agentpass' | chpasswd \
    && printf '%s\n' JBSWY3DPEHPK3PXP '" TOTP_AUTH' '" WINDOW_SIZE 17' >/home/agent/.google_authenticator \
    && chown agent:agent /home/agent/.google_authenticator && chmod 400 /home/agent/.google_authenticator \
    && echo 'auth required pam_google_authenticator.so' >>/etc/pam.d/sshd
# In a file Debian's sshd_config includes first (the first value wins):
# only keyboard-interactive, so the code is always asked after the password.
RUN printf '%s\n' 'KbdInteractiveAuthentication yes' 'AuthenticationMethods keyboard-interactive' 'MaxStartups 200:30:400' \
      >/etc/ssh/sshd_config.d/lab.conf
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
