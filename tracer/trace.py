#!/bin/env python3

import argparse
import logging
import os
import pathlib
import re
import sys
import time
from typing import Union
import frida

wd = os.path.dirname(os.path.abspath(__file__))
MODULE_JS_PATH = os.path.join(wd,'trace.js')
MODULE_C_ARM64_PATH = os.path.join(wd, 'trace_arm64.c')
TRACES_DIR = os.path.join(wd, "traces")

pathlib.Path(TRACES_DIR).mkdir(exist_ok=True)

def file_read(path: str) -> str:
    root_dir = os.path.dirname(os.path.realpath(__file__))
    with open(os.path.join(root_dir, path), 'r') as fd:
        return fd.read()


def parse_entrypoint(value: str) -> Union[str, int]:
    if value.lower().startswith('0x'):
        try:
            return int(value, 16)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                'entrypoint offsets must be hexadecimal values, such as 0x1234'
            ) from exc
    return value


last_modules = None
last_trace = None
def file_append(path: str, data: str, is_modules: bool):
    global last_modules, last_trace
    root_dir = os.path.dirname(os.path.realpath(__file__))
    filepath = os.path.join(root_dir, path)
    if not os.path.isfile(filepath):
        logging.info("Creating file "+filepath)

    if is_modules:
        last_modules = filepath
    else:
        last_trace = filepath

    with open(filepath, 'a') as fd:
        return fd.write(data)

def do_attach(args):
    do_trace(args)

def do_trace(args):
    global slide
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

        epoch = str(int(time.time()))
        slide = None
        seen_tids = set()
        midline_break = {}
        logging.info('Loading JS module...')
        script = sess.create_script(file_read(MODULE_JS_PATH))
        def on_message(msg, data):
            global slide
            logging.debug(f'message: {msg}')

            if msg['type'] == 'error':
                # TODO: handle errors
                raise Exception(f'Script error: `{msg["description"]}`')
            elif msg['type'] == 'send':
                payload = msg['payload']

                if isinstance(payload, str):
                    logging.info("JS | "+payload)
                    return

                if payload['id'] == 'slide':
                    slide = int(payload['slide'], 0)
                    logging.info(f'Received ASLR slide: 0x{slide:x}.')
                    return
                elif payload['id'] == 'trace':
                    tid = payload['tid']
                    data = payload['data']
                    if not data:
                        return
                    if tid in midline_break and midline_break[tid]:
                        newline_idx = data.find("\n")
                        data = data[:newline_idx] + re.sub("^,", "", data[newline_idx:], flags=re.M)
                    else:
                        data = re.sub("^,", "", data, flags=re.M)
                    path = f'{TRACES_DIR}/' + re.sub("[^a-zA-Z_0-9.]", "", f'{process}_{epoch}_{tid}.tenet')
                    if tid not in seen_tids:
                        logging.info(f'Received trace data for new thread {tid}.')
                        if slide is None:
                            logging.warning('ASLR slide is not known.')
                        else:
                            data = f'slide=0x{slide:x}\n' + data
                        seen_tids.add(tid)
                    midline_break[tid] = data[-1] != "\n"
                    logging.info(f'Writing trace data of {len(data)} bytes...')
                    file_append(path, data, False)
                    return
                elif payload['id'] == 'module':
                    path = f'{TRACES_DIR}/' + re.sub("[^a-zA-Z_0-9.]", "", f'{process}_{epoch}.modules')
                    data = payload["name"] + " " + payload['start'] + " " + payload['end'] + "\n"
                    file_append(path, data, True)
                    return

                logging.info(f'agent message: {payload}')


        script.on('message', on_message)
        script.load()

        script.exports_sync.send_src({
            'src': file_read(MODULE_C_ARM64_PATH),
            'is_c': True,
        })

        arch = script.exports_sync.arch()
        if arch != 'arm64' and arch != "arm" and arch != "x64" and arch != "ia32":
            logging.error(f'Process architecture {arch} is not supported.')
            return 1

        script.exports_sync.configure({
            'module': args.module,
            'traced_module': args.traced_module or args.module,
            'exclude': args.exclude,
            'entrypoint': args.entrypoint,
            'needmem': True,
            'swap_rw': True,
            'slow': False,
        })

        logging.info('Press Enter to start tracing')
        sys.stdin.readline()

        logging.info('Tracing...')
        errcode = script.exports_sync.start()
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

    parser.add_argument(
        '--module',
        required=True,
        help='library name to trace',
    )

    parser.add_argument(
        '--traced-module',
        help='library name whose instructions are traced (defaults to --module)',
    )

    parser.add_argument(
        '--entrypoint',
        type=parse_entrypoint,
        required=True,
        help='function name or hexadecimal module-relative offset used as the trace entrypoint',
    )

    parser.add_argument(
        '--exclude',
        action='store_true',
        help='exclude modules other than the traced library',
    )

    args = parser.parse_args()

    logging.basicConfig(format='%(asctime)s %(levelname)8s | %(message)s',
        level=logging.DEBUG if args.verbose else logging.INFO)

    return do_attach(args)


if __name__ == '__main__':
    errcode = main()
    sys.exit(errcode)
