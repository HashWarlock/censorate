rule Censorate_Lab_Marker {
    strings:
        $marker = "Censorate-Managed-Endpoint-Test-Only-A7231" ascii
    condition:
        uint32(0) == 0x464c457f and $marker
}
