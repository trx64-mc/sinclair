# T149 (D5): the SD interface with IOB flops and its constraints, for the flat build of zxnext.
# Sourced by cores/zxnext/mono/build_mono.tcl with host/ as the working directory, AFTER gideon_vhdl.tcl (it needs $gvhdl)
# and BEFORE read_vhdl; the constraints are read after pins.xdc (trx_sd_xdc).
#
# trx_sd_add: the core's host/sd_port.vhd (the entity ultimate_sys.vhd instantiates) wraps sd_spi_peripheral_io, so sd_spi.vhd
# goes into $gvhdl in front of it. It fails when the list does not hold sd_port.vhd.
proc trx_sd_add {} {
    global hd
    upvar 1 gvhdl gvhdl
    set k [lsearch -exact $gvhdl $hd/sd_port.vhd]
    if {$k < 0} { error "T149 SD: sd_port.vhd is not in \$gvhdl" }
    set gvhdl [linsert $gvhdl $k ../cores/amiga1200/sd/sd_spi.vhd]
}

proc trx_sd_xdc {} { read_xdc ../cores/amiga1200/sd/sd_timing.xdc }

# trx_report_sd: the SD pins' flops and paths on the routed design. One line per flop (IN_IOB=1 when the site is an ILOGIC/OLOGIC;
# Vivado has no IS_IOB property on these cells), one per path group (worst slack of the pad paths).
proc trx_report_sd {} {
    set cells [get_cells -hier -quiet -filter {NAME =~ *i_sd/*spi1/sck_o_reg* || NAME =~ *i_sd/*spi1/mosi_o_reg* || NAME =~ *i_sd/*spi1/ssn_o_reg* || NAME =~ *i_sd/*spi1/miso_i_reg*}]
    if {[llength $cells] == 0} { puts "=== T149 SD IOB: WARNING no SD flops found" }
    foreach c $cells {
        set site [get_property SITE $c]
        puts "=== T149 SD IOB: $c SITE=$site IN_IOB=[expr {[regexp {^(ILOGIC|OLOGIC)} $site] ? 1 : 0}] IOB=[get_property IOB $c]"
    }
    foreach {tag sel} [list \
        miso [list -from [get_ports SD_MISO]] \
        out  [list -to [get_ports {SD_MOSI SD_SSn}]]] {
        foreach dt {max min} {
            set p [lindex [get_timing_paths -quiet -delay_type $dt -max_paths 1 {*}$sel] 0]
            if {$p eq ""} { puts "=== T149 SD paths: $tag $dt: none (unconstrained?)" } else {
                puts "=== T149 SD paths: $tag $dt: slack [get_property SLACK $p] ns, [get_property STARTPOINT_PIN $p] -> [get_property ENDPOINT_PIN $p]"
            }
        }
    }
}
