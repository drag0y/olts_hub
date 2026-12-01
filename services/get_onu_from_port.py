from db_services.db_ports import PortsServiceDb
from db_services.db_onu import OnuServiceDb


def get_onu_from_port(olt_id, port_oid):
    '''
    Поиск ОНУ в базе по порту ОЛТа BDCOM
    '''
    onuonport = PortsServiceDb()
    portinfo = onuonport.find_port_by_oid(olt_id, port_oid)
    for p in portinfo:
        portonu_out = p.pon_port

    getallonu = onuonport.find_port(olt_id, f"{portonu_out}:%")

    oltportinfo = []
    for onu in getallonu:
        
    # Делаем список со словарями в которых пон порт с индексом ону, oid порта
        oltportinfo.append(
            {
                'ponport': onu.pon_port,
                'portoid': onu.port_oid, 
            }
        )
    db_onuinfo = []

    for o in oltportinfo:
        # Создаём список со словарями, в которых информация об ОНУ из БД
        onuid = o['ponport'].split(':')[1]
        ponport = o['ponport'].split(':')[0]

        sqlgetonu = OnuServiceDb()
        getonu = sqlgetonu.find_onu_on_port(olt_id, o['portoid'])

        for ol in getonu:
            db_onuinfo.append(
                {
                'id' :     onuid,
                'onu':     ol['onu'],
                'ponport': ponport,
                "portoid": o['portoid'], 
                }
            )

    return db_onuinfo