FROM wazuh/wazuh-manager:4.14.5
COPY deploy/wazuh /wazuh-config-mount
# Events go to Active Response. No external indexer is part of this lab.
RUN rm -r /etc/services.d/filebeat
