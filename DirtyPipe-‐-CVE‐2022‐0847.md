# Notes
flag defined in /include/linux/[pipe_fs_i.h](https://elixir.bootlin.com/linux/v6.8/source/include/linux/pipe_fs_i.h)
since the flag is only set when the buffers are full, attempt to pull the flag when the pipe is opened for a splice syscall.
If that flag is set then we block