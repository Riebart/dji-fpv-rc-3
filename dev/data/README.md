Collect by running 

```
dd if=/dev/slave_nrf52810_rx bs=4096 count=512 | gzip -9c - | base64
```

on the goggles while twiddling the controller inputs.
