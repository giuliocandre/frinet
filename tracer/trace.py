#!/bin/env python3

import argparse
import logging
import os
import sys
import frida

wd = os.path.dirname(os.path.abspath(__file__))
MODULE_JS_PATH = os.path.join(wd,'trace.js')

def file_read(path: str) -> str:
    root_dir = os.path.dirname(os.path.realpath(__file__))
    with open(os.path.join(root_dir, path), 'r') as fd:
        return fd.read()

def do_attach(args):
    do_trace(args)

def do_trace(args):
    devmgr = frida.get_device_manager()

    if args.usb:
        logging.info('Connecting to USB device...')
        try:
            dev = devmgr.get_usb_device()
        except frida.InvalidArgumentError as exc:
            logging.error(f'Cannot connect to USB device: `{exc}`.')
            return 1
    else:
        logging.info('Using local device')
        dev = devmgr.get_local_device()
    try:
        sysenv = dev.query_system_parameters()
        logging.debug(f'sysenv: {sysenv}')
        logging.info(f'''Connected to device ({sysenv['arch']} {sysenv['platform']} {sysenv['os']['name']} {sysenv['os']['version']}).''')

        process = args.pid
        logging.info(f'Attaching to PID {process}...')
        sess = dev.attach(process)

        logging.info('Loading JS module...')
        script = sess.create_script(file_read(MODULE_JS_PATH))
        def on_message(msg, data):
            logging.debug(f'message: {msg}')

            if msg['type'] == 'error':
                # TODO: handle errors
                raise Exception(f'Script error: `{msg["description"]}`')
            elif msg['type'] == 'send':
                logging.info(f'agent message: {msg["payload"]}')


        script.on('message', on_message)
        script.load()

        arch = script.exports_sync.arch()
        if arch != 'arm64' and arch != "arm" and arch != "x64" and arch != "ia32":
            logging.error(f'Process architecture {arch} is not supported.')
            return 1

        logging.info('Press Enter to start tracing')
        sys.stdin.readline()

        logging.info('Tracing...')
        errcode = script.exports_sync.start(
            None,
            None,
            []
        )
        logging.debug(f'errcode: {errcode}')

        if errcode != 0:
            logging.error('Something went wrong.')
            return 1

        logging.info('Press Enter to stop tracing')
        sys.stdin.readline()

        script.exports_sync.stop()
        script.unload()
        sess.detach()
    except frida.ServerNotRunningError as exc:
        logging.error(f'Cannot connect to remote frida server: `{exc}`.')
        return 1
    except frida.ProcessNotFoundError as exc:
        logging.error(f'Unable to find process: `{exc}`.')
        return 1
    except frida.TransportError as exc:
        logging.critical(f'Connection to remote frida server closed: `{exc}`.')
        return 1
    except frida.ProcessNotRespondingError as exc:
        logging.critical(f'Process is not responding: `{exc}`.')
        return 1
    except frida.InvalidOperationError as exc:
        logging.critical(f'Aw, Snap! Something went wrong: `{exc}`.')
        return 1

    return 0


def main():
    parser = argparse.ArgumentParser('Tenet Frida Tracer')

    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='verbose output'
    )

    parser.add_argument(
        '-U', '--usb',
        action='store_true',
        help='connect to USB device',
    )

    parser.add_argument(
        '--pid',
        type=int,
        required=True,
        help='target process PID to attach to'
    )

    args = parser.parse_args()

    logging.basicConfig(format='%(asctime)s %(levelname)8s | %(message)s',
        level=logging.DEBUG if args.verbose else logging.INFO)

    return do_attach(args)


if __name__ == '__main__':
    errcode = main()
    sys.exit(errcode)
