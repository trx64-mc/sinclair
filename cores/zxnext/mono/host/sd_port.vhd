-- The SD card port of the ZX Next: its own block in place of sd-slow or sd-fast. ultimate_sys.vhd instantiates `sd_port` as i_sd;
-- this one wraps T149's sd_spi_peripheral_io (cores/amiga1200/sd/sd_spi.vhd, IOB flops, 25 MHz). It has no memory master, so
-- mem_req is idle and tick_ms is not used. Byte 0x1C of the window reads the CRC7 register's alias (odd): the driver takes the byte mode.
library ieee;
use ieee.std_logic_1164.all;

library work;
use work.io_bus_pkg.all;
use work.mem_bus_pkg.all;

entity sd_port is
port (
    clock       : in  std_logic;
    reset       : in  std_logic;
    tick_ms     : in  std_logic;

    io_req      : in  t_io_req;
    io_resp     : out t_io_resp;

    mem_req     : out t_mem_req_32;
    mem_resp    : in  t_mem_resp_32;

    SD_DETECTn  : in  std_logic := '1';
    SD_WRPROTn  : in  std_logic := '1';
    SPI_SSn     : out std_logic;
    SPI_CLK     : out std_logic;
    SPI_MOSI    : out std_logic;
    SPI_MISO    : in  std_logic );
end sd_port;

architecture iob of sd_port is
begin
    mem_req <= c_mem_req_32_init;

    i_spi: entity work.sd_spi_peripheral_io
    generic map (
        g_fixed_rate => false,
        g_init_rate  => 500,
        g_crc        => true )
    port map (
        clock       => clock,
        reset       => reset,
        io_req      => io_req,
        io_resp     => io_resp,
        busy        => open,
        SD_DETECTn  => SD_DETECTn,
        SD_WRPROTn  => SD_WRPROTn,
        SPI_SSn     => SPI_SSn,
        SPI_CLK     => SPI_CLK,
        SPI_MOSI    => SPI_MOSI,
        SPI_MISO    => SPI_MISO );
end iob;
